//! State transitions for procedural languages and transforms.

use crate::_internal::analysis::facts::{
    AlterLanguageActionFact, AlterLanguageFact, CreateLanguageFact, CreateTransformFact,
    DropLanguageFact, DropTransformFact,
};
use crate::_internal::analysis::state::{AnalysisState, EvidenceCode, MutationResult};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::{LanguageCache, TransformCache};
impl AnalysisState {
    pub(in crate::_internal::analysis::state) fn apply_create_language(
        &mut self,
        fact: &CreateLanguageFact,
    ) -> MutationResult {
        if self.local.languages.contains_key(&fact.name) && !fact.or_replace {
            return MutationResult::conflict(format!("language \"{}\" already exists", fact.name));
        }
        let handler = fact.handler.as_ref().map(|qn| {
            let id = self.resolve_extensibility_object_id(qn);
            ObjectId::new(id.schema, format!("{}()", id.name))
        });
        let inline_handler = fact.inline_handler.as_ref().map(|qn| {
            let id = self.resolve_extensibility_object_id(qn);
            ObjectId::new(id.schema, format!("{}(internal)", id.name))
        });
        let validator = fact.validator.as_ref().map(|qn| {
            let id = self.resolve_extensibility_object_id(qn);
            ObjectId::new(id.schema, format!("{}(oid)", id.name))
        });
        self.snapshot_languages();
        self.local.languages.insert(
            fact.name.clone(),
            LanguageCache {
                name: fact.name.clone(),
                owner: Some(self.local.current_role.clone()),
                trusted: fact.trusted,
                handler,
                inline_handler,
                validator,
            },
        );
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_alter_language(
        &mut self,
        fact: &AlterLanguageFact,
    ) -> MutationResult {
        if !self.local.languages.contains_key(&fact.name) {
            if self.local.languages_authoritative {
                return MutationResult::conflict(format!(
                    "language \"{}\" does not exist",
                    fact.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        match &fact.action {
            AlterLanguageActionFact::RenameTo(new_name) => {
                if self.local.languages.contains_key(new_name) {
                    return MutationResult::conflict(format!(
                        "language \"{new_name}\" already exists"
                    ));
                }
                self.snapshot_languages();
                if let Some(mut entry) = self.local.languages.remove(&fact.name) {
                    entry.name = new_name.clone();
                    self.local.languages.insert(new_name.clone(), entry);
                }
                // Propagate language rename to dependent transforms.
                let affected: Vec<(ObjectId, String)> = self
                    .local
                    .transforms
                    .keys()
                    .filter(|(_, lang)| lang == &fact.name)
                    .cloned()
                    .collect();
                if !affected.is_empty() {
                    self.snapshot_transforms();
                    for key in affected {
                        if let Some(mut tr) = self.local.transforms.remove(&key) {
                            tr.language = new_name.clone();
                            self.local
                                .transforms
                                .insert((tr.type_id.clone(), new_name.clone()), tr);
                        }
                    }
                }
            }
            AlterLanguageActionFact::OwnerTo(role) => {
                if let Err(res) = self.validate_role_facts(std::slice::from_ref(role)) {
                    return res;
                }
                let owner = self
                    .role_fact_identity(role)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| self.local.current_role.clone());
                self.snapshot_languages();
                if let Some(entry) = self.local.languages.get_mut(&fact.name) {
                    entry.owner = Some(owner);
                }
            }
        }
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_language(
        &mut self,
        fact: &DropLanguageFact,
    ) -> MutationResult {
        let plpgsql_ext_present = match self.local.extensions.get("plpgsql") {
            Some(crate::_internal::model::extension::ExtensionOverlay::Present(_)) => true,
            Some(crate::_internal::model::extension::ExtensionOverlay::Dropped) => false,
            None => self.baseline_is_available(),
        };
        if fact.name.eq_ignore_ascii_case("plpgsql") && plpgsql_ext_present {
            return MutationResult::conflict(
                "cannot drop language plpgsql because extension plpgsql requires it".to_string(),
            );
        }
        if !self.local.languages.contains_key(&fact.name) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.languages_authoritative {
                return MutationResult::conflict(format!(
                    "language \"{}\" does not exist",
                    fact.name
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        let dep_functions: Vec<ObjectId> = self
            .local
            .functions
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                crate::_internal::model::function::FunctionOverlay::Present(func)
                    if func.language.eq_ignore_ascii_case(&fact.name) =>
                {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        if !dep_functions.is_empty() && !fact.cascade {
            return MutationResult::conflict(format!(
                "cannot drop language \"{}\" because function {} depends on it; use CASCADE",
                fact.name, dep_functions[0]
            ));
        }
        let dep_transforms: Vec<(ObjectId, String)> = self
            .local
            .transforms
            .keys()
            .filter(|(_, lang)| lang == &fact.name)
            .cloned()
            .collect();
        if !dep_transforms.is_empty() && !fact.cascade {
            return MutationResult::conflict(format!(
                "cannot drop language \"{}\" because transform for {} depends on it; use CASCADE",
                fact.name, dep_transforms[0].0
            ));
        }
        if !dep_functions.is_empty() {
            let res = self.drop_routine_ids(&dep_functions, true);
            if !matches!(res, MutationResult::Applied | MutationResult::NoOp) {
                return res;
            }
        }
        if !dep_transforms.is_empty() {
            self.snapshot_transforms();
            for key in dep_transforms {
                self.local.transforms.remove(&key);
            }
        }
        self.snapshot_languages();
        self.local.languages.remove(&fact.name);
        MutationResult::Applied
    }

    // ── Transforms ────────────────────────────────────────────────────────

    pub(in crate::_internal::analysis::state) fn apply_create_transform(
        &mut self,
        fact: &CreateTransformFact,
    ) -> MutationResult {
        if !self.local.languages.contains_key(&fact.language) && self.local.languages_authoritative
        {
            return MutationResult::conflict(format!(
                "language \"{}\" does not exist",
                fact.language
            ));
        }
        if self.baseline_is_available()
            && self.baseline_has_coverage(crate::_internal::db::cache::CatalogFamily::Types)
            && !self.declared_type_resolves(&fact.type_name)
        {
            return MutationResult::conflict(format!("type \"{}\" does not exist", fact.type_name));
        }
        let type_id = self.resolve_extensibility_type_id(&fact.type_name);
        let key = (type_id.clone(), fact.language.clone());
        if self.local.transforms.contains_key(&key) && !fact.or_replace {
            return MutationResult::conflict(format!(
                "transform for type {} language \"{}\" already exists",
                type_id, fact.language
            ));
        }
        let from_sql = fact.from_sql.as_ref().map(|qn| {
            let id = self.resolve_extensibility_object_id(qn);
            ObjectId::new(id.schema, format!("{}(internal)", id.name))
        });
        let to_sql = fact.to_sql.as_ref().map(|qn| {
            let id = self.resolve_extensibility_object_id(qn);
            ObjectId::new(id.schema, format!("{}(internal)", id.name))
        });
        self.snapshot_transforms();
        self.local.transforms.insert(
            key,
            TransformCache {
                type_id,
                language: fact.language.clone(),
                from_sql,
                to_sql,
            },
        );
        MutationResult::Applied
    }

    pub(in crate::_internal::analysis::state) fn apply_drop_transform(
        &mut self,
        fact: &DropTransformFact,
    ) -> MutationResult {
        let type_id = self.resolve_extensibility_type_id(&fact.type_name);
        let key = (type_id.clone(), fact.language.clone());
        if !self.local.transforms.contains_key(&key) {
            if fact.if_exists {
                return MutationResult::NoOp;
            }
            if self.local.transforms_authoritative {
                return MutationResult::conflict(format!(
                    "transform for type {} language \"{}\" does not exist",
                    type_id, fact.language
                ));
            }
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        self.snapshot_transforms();
        self.local.transforms.remove(&key);
        MutationResult::Applied
    }

    // ── Operators ─────────────────────────────────────────────────────────
}
