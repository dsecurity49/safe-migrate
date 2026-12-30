//! State transitions for collations and encoding conversions.

use crate::_internal::model::relation::RelationOverlay;
use crate::_internal::model::types::TypeOverlay;

use crate::_internal::analysis::facts::{
    AlterCollationActionFact, AlterCollationFact, AlterConversionActionFact, AlterConversionFact,
    CreateCollationFact, CreateConversionFact, DropCollationFact, DropConversionFact,
};
use crate::_internal::analysis::state::{AnalysisState, EvidenceCode, MutationResult};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::ConversionCache;
impl AnalysisState {
    pub(in crate::_internal::analysis::state) fn apply_create_collation(
        &mut self,
        fact: &CreateCollationFact,
    ) -> MutationResult {
        let id = self.resolve_extensibility_object_id(&fact.name);
        if let Err(conflict) = self.ensure_schema_target(&id.schema) {
            return conflict;
        }
        if let Some(ref from_qn) = fact.from_collation
            && self.local.collations_authoritative
        {
            let written = crate::_internal::model::index::WrittenName {
                schema: from_qn.schema.as_ref().map(|s| s.resolve()),
                name: from_qn.name.resolve(),
            };
            if self
                .local
                .collations
                .resolve(&written, &self.local.search_path)
                .is_none()
            {
                return MutationResult::conflict(format!(
                    "collation \"{}\" does not exist",
                    from_qn.name.resolve()
                ));
            }
        }
        if self.local.collations.has(&id.schema, &id.name) {
            if fact.if_not_exists {
                return MutationResult::NoOp;
            }
            return MutationResult::conflict(format!("collation \"{}\" already exists", id.name));
        }
        self.snapshot_collations();
        self.local.collations = self.local.collations.insert_one(&id.schema, &id.name);
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_collation(
        &mut self,
        fact: &AlterCollationFact,
    ) -> MutationResult {
        let id = self.lookup_collation_id(&fact.name);
        if !self.local.collations.has(&id.schema, &id.name) {
            if self.local.collations_authoritative {
                return MutationResult::conflict(format!(
                    "collation \"{}\" does not exist",
                    id.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &fact.action {
            AlterCollationActionFact::RefreshVersion => {}
            AlterCollationActionFact::RenameTo(new_name) => {
                if self.local.collations.has(&id.schema, new_name) {
                    return MutationResult::conflict(format!(
                        "collation \"{new_name}\" already exists"
                    ));
                }
                let new_id = ObjectId::new(&id.schema, new_name);
                let updated = self
                    .local
                    .collations
                    .rename_one(&id.schema, &id.name, new_name);
                self.snapshot_collations();
                self.remap_collation_references(&id, &new_id);
                self.local.collations = updated;
            }
            AlterCollationActionFact::OwnerTo(role) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                    return res;
                }
            }
            AlterCollationActionFact::SetSchema(new_schema) => {
                if let Err(conflict) = self.ensure_schema_target(new_schema) {
                    return conflict;
                }
                if self.local.collations.has(new_schema, &id.name) {
                    return MutationResult::conflict(format!(
                        "collation \"{}\" already exists in schema \"{new_schema}\"",
                        id.name
                    ));
                }
                let new_id = ObjectId::new(new_schema, &id.name);
                let updated = self
                    .local
                    .collations
                    .move_one(&id.schema, &id.name, new_schema);
                self.snapshot_collations();
                self.remap_collation_references(&id, &new_id);
                self.local.collations = updated;
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_collation(
        &mut self,
        fact: &DropCollationFact,
    ) -> MutationResult {
        let mut to_drop = Vec::new();
        for qn in &fact.names {
            let id = self.lookup_collation_id(qn);
            if self.local.collations.has(&id.schema, &id.name) {
                to_drop.push(id);
            } else if !fact.if_exists {
                if self.local.collations_authoritative {
                    return MutationResult::conflict(format!(
                        "collation \"{}\" does not exist",
                        id.name
                    ));
                }
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
        }
        if to_drop.is_empty() {
            return MutationResult::NoOp;
        }
        for id in &to_drop {
            if let Some(result) = self.extension_member_drop_conflict(
                crate::_internal::model::extension::ExtensionMemberKind::Collation,
                id,
                "collation",
            ) {
                return result;
            }
            if !fact.cascade && self.collation_has_dependents(id) {
                return MutationResult::conflict(format!(
                    "cannot drop collation \"{}\" because other objects depend on it; use CASCADE",
                    id.name
                ));
            }
        }
        let mut updated = self.local.collations.clone();
        for id in to_drop {
            updated = updated.drop_one(&id.schema, &id.name);
        }
        self.snapshot_collations();
        self.local.collations = updated;
        MutationResult::Applied
    }

    fn collation_matches_ref(
        search_path: &[crate::_internal::analysis::state::SearchPathEntry],
        collations: &crate::_internal::model::collation::CollationCatalogue,
        coll_ref: &str,
        id: &ObjectId,
    ) -> bool {
        let trimmed = coll_ref.trim().trim_matches('"');
        if let Some((schema, name)) = trimmed.rsplit_once('.') {
            schema.trim_matches('"').eq_ignore_ascii_case(&id.schema)
                && name.trim_matches('"').eq_ignore_ascii_case(&id.name)
        } else {
            if !trimmed.eq_ignore_ascii_case(&id.name) {
                return false;
            }
            for schema in search_path
                .iter()
                .filter_map(crate::_internal::analysis::state::SearchPathEntry::searched_schema)
            {
                if schema == id.schema {
                    return true;
                }
                if collations.has(schema, &id.name) {
                    return false;
                }
            }
            id.schema == "public"
        }
    }

    fn collation_has_dependents(&self, id: &ObjectId) -> bool {
        let sp = &self.local.search_path;
        let cols = &self.local.collations;
        let in_relations = self.local.relations.values().any(|ov| {
            matches!(ov, RelationOverlay::Present(rel)
                if rel.column_collations.values().any(|c| Self::collation_matches_ref(sp, cols, c, id)))
        });
        if in_relations {
            return true;
        }
        self.local.types.values().any(|ov| match ov {
            TypeOverlay::Present(ty) => match &ty.kind {
                crate::_internal::model::types::TypeKind::Composite { fields } => {
                    fields.iter().any(|f| {
                        f.collation_id.as_ref() == Some(id)
                            || f.collation
                                .as_deref()
                                .is_some_and(|c| Self::collation_matches_ref(sp, cols, c, id))
                    })
                }
                _ => false,
            },
            _ => false,
        })
    }

    fn remap_collation_references(&mut self, old_id: &ObjectId, new_id: &ObjectId) {
        let new_qualified = format!("{}.{}", new_id.schema, new_id.name);
        let rel_ids: Vec<ObjectId> = self
            .local
            .relations
            .iter()
            .filter_map(|(rel_id, ov)| match ov {
                RelationOverlay::Present(rel)
                    if rel.column_collations.values().any(|c| {
                        Self::collation_matches_ref(
                            &self.local.search_path,
                            &self.local.collations,
                            c,
                            old_id,
                        )
                    }) =>
                {
                    Some(rel_id.clone())
                }
                _ => None,
            })
            .collect();
        for rel_id in rel_ids {
            self.snapshot_relation(&rel_id);
            let sp = &self.local.search_path;
            let cols = &self.local.collations;
            if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&rel_id) {
                for coll in rel.column_collations.values_mut() {
                    if Self::collation_matches_ref(sp, cols, coll, old_id) {
                        *coll = if coll.contains('.') || old_id.schema != new_id.schema {
                            new_qualified.clone()
                        } else {
                            new_id.name.clone()
                        };
                    }
                }
            }
        }
        let type_ids: Vec<ObjectId> = self
            .local
            .types
            .iter()
            .filter_map(|(ty_id, ov)| match ov {
                TypeOverlay::Present(ty) => match &ty.kind {
                    crate::_internal::model::types::TypeKind::Composite { fields }
                        if fields.iter().any(|f| {
                            f.collation_id.as_ref() == Some(old_id)
                                || f.collation.as_deref().is_some_and(|c| {
                                    Self::collation_matches_ref(
                                        &self.local.search_path,
                                        &self.local.collations,
                                        c,
                                        old_id,
                                    )
                                })
                        }) =>
                    {
                        Some(ty_id.clone())
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect();
        for ty_id in type_ids {
            self.snapshot_type(&ty_id);
            let sp = &self.local.search_path;
            let cols = &self.local.collations;
            if let Some(TypeOverlay::Present(ty)) = self.local.types.get_mut(&ty_id)
                && let crate::_internal::model::types::TypeKind::Composite { fields } = &mut ty.kind
            {
                for f in fields {
                    if f.collation_id.as_ref() == Some(old_id)
                        || f.collation
                            .as_deref()
                            .is_some_and(|c| Self::collation_matches_ref(sp, cols, c, old_id))
                    {
                        f.collation_id = Some(new_id.clone());
                        f.collation = Some(new_qualified.clone());
                    }
                }
            }
        }
    }

    // ── Conversions ───────────────────────────────────────────────────────

    pub(in crate::_internal::analysis::state) fn apply_create_conversion(
        &mut self,
        fact: &CreateConversionFact,
    ) -> MutationResult {
        let id = self.resolve_extensibility_object_id(&fact.name);
        if let Err(conflict) = self.ensure_schema_target(&id.schema) {
            return conflict;
        }
        if self.local.conversions.contains_key(&id) {
            return MutationResult::conflict(format!("conversion \"{}\" already exists", id.name));
        }
        let function = fact.function.as_ref().map(|qn| {
            let fid = self.resolve_extensibility_object_id(qn);
            ObjectId::new(
                fid.schema,
                format!(
                    "{}(integer,integer,cstring,internal,integer,boolean)",
                    fid.name
                ),
            )
        });
        self.snapshot_conversions();
        self.local.conversions.insert(
            id.clone(),
            ConversionCache {
                schema: id.schema,
                name: id.name,
                source_encoding: fact.source_encoding.clone(),
                dest_encoding: fact.dest_encoding.clone(),
                function,
                is_default: fact.is_default,
                owner: Some(self.local.current_role.clone()),
            },
        );
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_conversion(
        &mut self,
        fact: &AlterConversionFact,
    ) -> MutationResult {
        let id = self.lookup_conversion_id(&fact.name);
        if !self.local.conversions.contains_key(&id) {
            if self.local.conversions_authoritative {
                return MutationResult::conflict(format!(
                    "conversion \"{}\" does not exist",
                    id.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &fact.action {
            AlterConversionActionFact::RenameTo(new_name) => {
                let new_id = ObjectId::new(id.schema.clone(), new_name.clone());
                if self.local.conversions.contains_key(&new_id) {
                    return MutationResult::conflict(format!(
                        "conversion \"{new_name}\" already exists"
                    ));
                }
                self.snapshot_conversions();
                if let Some(mut entry) = self.local.conversions.remove(&id) {
                    entry.name = new_name.clone();
                    self.local.conversions.insert(new_id, entry);
                }
            }
            AlterConversionActionFact::OwnerTo(role) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                    return res;
                }
                let owner = self
                    .role_fact_identity(role)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| self.local.current_role.clone());
                self.snapshot_conversions();
                if let Some(entry) = self.local.conversions.get_mut(&id) {
                    entry.owner = Some(owner);
                }
            }
            AlterConversionActionFact::SetSchema(new_schema) => {
                if let Err(conflict) = self.ensure_schema_target(new_schema) {
                    return conflict;
                }
                let new_id = ObjectId::new(new_schema.clone(), id.name.clone());
                if self.local.conversions.contains_key(&new_id) {
                    return MutationResult::conflict(format!(
                        "conversion \"{}\" already exists in schema \"{new_schema}\"",
                        id.name
                    ));
                }
                self.snapshot_conversions();
                if let Some(mut entry) = self.local.conversions.remove(&id) {
                    entry.schema = new_schema.clone();
                    self.local.conversions.insert(new_id, entry);
                }
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_conversion(
        &mut self,
        fact: &DropConversionFact,
    ) -> MutationResult {
        let id = self.lookup_conversion_id(&fact.name);
        if !self.local.conversions.contains_key(&id) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.conversions_authoritative {
                return MutationResult::conflict(format!(
                    "conversion \"{}\" does not exist",
                    id.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        self.snapshot_conversions();
        self.local.conversions.remove(&id);
        MutationResult::Applied
    }

    // ── Text Search Objects ───────────────────────────────────────────────
}
