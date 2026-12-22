//! State transitions for collations and encoding conversions.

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
                let updated = self
                    .local
                    .collations
                    .rename_one(&id.schema, &id.name, new_name);
                self.snapshot_collations();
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
                let updated = self
                    .local
                    .collations
                    .move_one(&id.schema, &id.name, new_schema);
                self.snapshot_collations();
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
        let mut updated = self.local.collations.clone();
        for id in to_drop {
            updated = updated.drop_one(&id.schema, &id.name);
        }
        self.snapshot_collations();
        self.local.collations = updated;
        MutationResult::Applied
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
