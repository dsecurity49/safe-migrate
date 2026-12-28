//! Schema lifecycle state transitions (`CREATE/ALTER/DROP SCHEMA`) and schema lookup helpers.
//!
//! Handles `DROP SCHEMA ... RESTRICT` vs. `CASCADE`, moving or removing all contained relations,
//! sequences, types, routines, and statistics objects when a schema is renamed or dropped.

use super::*;
use super::{AnalysisState, MutationResult, ObjectLookup};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{PublicationObjectFact, PublicationScope};
use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::{
    AlterSchemaMutation, CreateSchemaMutation, DropSchemaMutation,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::function::FunctionOverlay;
use crate::_internal::model::relation::RelationOverlay;
use crate::_internal::model::replication::PublicationOverlay;
use crate::_internal::model::schema::{SchemaOverlay, SchemaState};
use crate::_internal::model::sequence::{SequenceKind, SequenceOverlay};
use crate::_internal::model::trigger::TriggerOverlay;
use crate::_internal::model::types::TypeOverlay;

type SchemaLookup = ObjectLookup;
type SequenceDrop = (ObjectId, SequenceKind, Option<(ObjectId, String)>);

impl AnalysisState {
    /// Validates and applies `CREATE SCHEMA`, rejecting reserved `pg_*` names and duplicate schemas
    /// (unless `IF NOT EXISTS`) and refreshing the resolved `search_path`.
    pub(super) fn apply_create_schema(
        &mut self,
        create_schema: &CreateSchemaMutation,
    ) -> MutationResult {
        match self.schema_lookup(&create_schema.name) {
            SchemaLookup::Present => {
                return if create_schema.if_not_exists {
                    MutationResult::NoOp
                } else {
                    MutationResult::conflict(format!(
                        "schema '{}' already exists",
                        create_schema.name
                    ))
                };
            }
            SchemaLookup::AuthoritativelyAbsent | SchemaLookup::Tombstone => {}
            SchemaLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            SchemaLookup::WrongKind => unreachable!("schemas have a dedicated namespace"),
        }
        let (owner_name, owner_known) = match &create_schema.authorization {
            Some(role) => match self.role_fact_identity(role) {
                Some(identity) => identity,
                None => {
                    self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
                    (self.local.current_role.clone(), false)
                }
            },
            None => (
                self.local.current_role.clone(),
                self.local.current_role_known,
            ),
        };
        if owner_known && self.local.roles_known && self.present_role(&owner_name).is_none() {
            return MutationResult::conflict(format!("role '{}' does not exist", owner_name));
        }
        if !owner_known || !self.local.roles_known {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let generation = self.local.generation_counter;
        self.snapshot_schema(&create_schema.name);
        self.local.schemas.insert(
            create_schema.name.clone(),
            SchemaOverlay::Present(SchemaState {
                name: create_schema.name.clone(),
                owner: ObjectId::new("", owner_name),
                generation,
            }),
        );
        self.snapshot_search_path();
        self.refresh_role_sensitive_search_path();
        MutationResult::Applied
    }

    /// Validates and applies `ALTER SCHEMA` (`RENAME TO` or `OWNER TO`), remapping all objects
    /// and dependency edges inside the schema when it is renamed.
    pub(super) fn apply_alter_schema(
        &mut self,
        alter_schema: &AlterSchemaMutation,
    ) -> MutationResult {
        match alter_schema {
            AlterSchemaMutation::OwnerTo { name, new_owner } => {
                match self.schema_lookup(name) {
                    SchemaLookup::Present => {}
                    SchemaLookup::Tombstone | SchemaLookup::AuthoritativelyAbsent => {
                        return MutationResult::conflict(format!(
                            "schema '{}' does not exist",
                            name
                        ));
                    }
                    SchemaLookup::Unknown => {
                        return self.unresolved(EvidenceCode::UnknownObjectState);
                    }
                    SchemaLookup::WrongKind => {
                        unreachable!("schemas do not share an overlay with other object kinds")
                    }
                }
                let Some((owner_name, owner_known)) = self.role_fact_identity(new_owner) else {
                    return self.unresolved(EvidenceCode::UnresolvedReference);
                };
                if owner_known && self.local.roles_known && self.present_role(&owner_name).is_none()
                {
                    return MutationResult::conflict(format!(
                        "role '{}' does not exist",
                        owner_name
                    ));
                }
                if !owner_known || !self.local.roles_known {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
                self.snapshot_schema(name);
                if let Some(SchemaOverlay::Present(schema)) = self.local.schemas.get_mut(name) {
                    schema.owner = ObjectId::new("", owner_name);
                }
                MutationResult::Applied
            }
            AlterSchemaMutation::Rename { old_name, new_name } => {
                match self.schema_lookup(old_name) {
                    SchemaLookup::Present => {}
                    SchemaLookup::Unknown => {
                        return self.unresolved(EvidenceCode::UnknownObjectState);
                    }
                    SchemaLookup::Tombstone | SchemaLookup::AuthoritativelyAbsent => {
                        return MutationResult::conflict(format!(
                            "schema '{}' does not exist",
                            old_name
                        ));
                    }
                    SchemaLookup::WrongKind => {
                        unreachable!("schemas do not share an overlay with other object kinds")
                    }
                }
                match self.schema_lookup(new_name) {
                    SchemaLookup::Present => {
                        return MutationResult::conflict(format!(
                            "schema '{}' already exists",
                            new_name
                        ));
                    }
                    SchemaLookup::Unknown => {
                        return self.unresolved(EvidenceCode::UnknownObjectState);
                    }
                    SchemaLookup::Tombstone | SchemaLookup::AuthoritativelyAbsent => {}
                    SchemaLookup::WrongKind => {
                        unreachable!("schemas do not share an overlay with other object kinds")
                    }
                }
                self.snapshot_search_path();
                self.rename_schema_namespace(old_name, new_name);
                MutationResult::Applied
            }
        }
    }

    /// Drop one or more schemas, including their dependent objects under CASCADE.
    /// `IF EXISTS` cannot excuse a schema the scoped baseline cannot see.
    pub(super) fn apply_drop_schema(&mut self, drop_schema: &DropSchemaMutation) -> MutationResult {
        for name in &drop_schema.names {
            if let Some(result) = self.extension_schema_drop_conflict(name) {
                return result;
            }
        }
        let mut unknown_target = false;
        for name in &drop_schema.names {
            match self.schema_lookup(name) {
                SchemaLookup::Present => {}
                SchemaLookup::Tombstone | SchemaLookup::AuthoritativelyAbsent => {
                    if !drop_schema.if_exists {
                        return MutationResult::conflict(format!(
                            "schema '{}' does not exist",
                            name
                        ));
                    }
                }
                SchemaLookup::Unknown => {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                    unknown_target = true;
                }
                SchemaLookup::WrongKind => {
                    unreachable!("schemas do not share an overlay with other object kinds")
                }
            }
        }
        // PostgreSQL resolves the complete object list before applying the
        // DROP. A scoped cache cannot prove an unknown schema is absent even
        // with IF EXISTS, so it cannot safely remove the known siblings.
        if unknown_target {
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        let present_names: Vec<String> = drop_schema
            .names
            .iter()
            .filter(|name| self.schema_is_present(name))
            .cloned()
            .collect();
        if present_names.is_empty() {
            return MutationResult::NoOp;
        }
        if drop_schema.cascade {
            self.snapshot_namespace();
            let dropped_schema_names: std::collections::HashSet<String> =
                present_names.iter().cloned().collect();
            // Types in the schema go with it, and their dependents outside it
            // (views casting to them, routines naming them, columns typed by
            // them) are the same closure a CASCADE type drop applies.
            let schema_types: Vec<ObjectId> = self
                .local
                .types
                .iter()
                .filter(|(id, overlay)| {
                    dropped_schema_names.contains(&id.schema)
                        && matches!(overlay, TypeOverlay::Present(_))
                })
                .map(|(id, _)| id.clone())
                .collect();
            if !schema_types.is_empty() && !self.apply_type_cascade(&schema_types) {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            let relation_roots: Vec<ObjectId> = self
                .local
                .relations
                .iter()
                .filter_map(|(id, overlay)| {
                    (dropped_schema_names.contains(&id.schema)
                        && matches!(overlay, RelationOverlay::Present(_)))
                    .then_some(id.clone())
                })
                .collect();
            let mut cascade = super::CascadeResult::default();
            for root in &relation_roots {
                let closure = self.get_cascade_closure(root);
                cascade.dropped_relations.extend(closure.dropped_relations);
                cascade.dropped_indexes.extend(closure.dropped_indexes);
                cascade
                    .dropped_constraints
                    .extend(closure.dropped_constraints);
            }
            let all_dropped_relations = cascade.dropped_relations;
            let dropped_relations: std::collections::HashSet<ObjectId> = all_dropped_relations
                .iter()
                .filter(|id| self.relation_is_present(id))
                .cloned()
                .collect();
            if all_dropped_relations
                .iter()
                .any(|id| !self.relation_is_present(id))
            {
                // A scoped cache may retain a dependency edge without the
                // dependent relation's catalog row. PostgreSQL would drop it,
                // but the simulator cannot reproduce its full state exactly.
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            for id in &dropped_relations {
                self.local
                    .relations
                    .insert(id.clone(), RelationOverlay::Dropped);
            }

            let types_to_drop: Vec<ObjectId> = self
                .local
                .types
                .keys()
                .filter(|id| dropped_schema_names.contains(&id.schema))
                .cloned()
                .collect();
            for id in types_to_drop {
                self.local.types.insert(id, TypeOverlay::Dropped);
            }

            let sequences_to_drop: Vec<SequenceDrop> = self
                .local
                .sequences
                .iter()
                .filter_map(|(id, overlay)| {
                    let SequenceOverlay::Present(sequence) = overlay else {
                        return None;
                    };
                    let owned_by_dropped_relation =
                        sequence.owned_by.as_ref().is_some_and(|(table, _)| {
                            all_dropped_relations.contains(self.local.graph.resolve_rename(table))
                        });
                    (dropped_schema_names.contains(&id.schema) || owned_by_dropped_relation)
                        .then(|| (id.clone(), sequence.kind.clone(), sequence.owned_by.clone()))
                })
                .collect();
            for (id, kind, owned_by) in sequences_to_drop {
                self.clear_sequence_defaults_on_cascade(&id, kind, owned_by);
                self.local.sequences.insert(id, SequenceOverlay::Dropped);
            }

            let mut functions_to_drop: std::collections::HashSet<ObjectId> = self
                .local
                .functions
                .keys()
                .filter(|id| dropped_schema_names.contains(&id.schema))
                .cloned()
                .collect();
            for edge in self.local.graph.edges() {
                if matches!(edge.kind, DependencyKind::RoutineUsesRelation { .. })
                    && all_dropped_relations
                        .contains(self.local.graph.resolve_rename(&edge.referenced))
                {
                    functions_to_drop.insert(edge.dependent.clone());
                }
            }
            loop {
                let mut grew = false;
                for edge in self.local.graph.edges() {
                    if matches!(edge.kind, DependencyKind::RoutineUsesRoutine { .. })
                        && functions_to_drop.contains(&edge.referenced)
                        && !functions_to_drop.contains(&edge.dependent)
                    {
                        functions_to_drop.insert(edge.dependent.clone());
                        grew = true;
                    }
                }
                if !grew {
                    break;
                }
            }
            let functions_list: Vec<ObjectId> = functions_to_drop.iter().cloned().collect();
            let mut surviving_reference = false;
            for id in &functions_list {
                if self.apply_routine_cascade_drop(id, &[], &[], &functions_to_drop) {
                    surviving_reference = true;
                }
            }
            if surviving_reference {
                self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
            }

            let triggers_to_drop: Vec<ObjectId> = self
                .local
                .triggers
                .iter()
                .filter_map(|(id, overlay)| {
                    let TriggerOverlay::Present(trigger) = overlay else {
                        return None;
                    };
                    let function_is_dropped = self.local.graph.edges().iter().any(|edge| {
                        matches!(
                            &edge.kind,
                            DependencyKind::TriggerOnTable {
                                trigger_id,
                                function_id,
                                ..
                            }
                                if trigger_id == id && functions_to_drop.contains(function_id)
                        )
                    });
                    (dropped_schema_names.contains(&id.schema)
                        || all_dropped_relations
                            .contains(self.local.graph.resolve_rename(&trigger.table_id))
                        || function_is_dropped)
                        .then_some(id.clone())
                })
                .collect();
            let dropped_trigger_ids: std::collections::HashSet<ObjectId> =
                triggers_to_drop.iter().cloned().collect();
            for id in triggers_to_drop {
                self.local.triggers.insert(id, TriggerOverlay::Dropped);
            }

            self.remove_dropped_constraints(&all_dropped_relations, &cascade.dropped_constraints);

            let pub_names: Vec<String> = self.local.publications.keys().cloned().collect();
            for pub_name in pub_names {
                let keep_flags: Option<Vec<bool>> = match self.local.publications.get(&pub_name) {
                    Some(PublicationOverlay::Present(publication)) => match &publication.scope {
                        PublicationScope::Explicit(objects) => Some(
                            objects
                                .iter()
                                .map(|object| match object {
                                    PublicationObjectFact::Table { name, .. } => {
                                        let schema_dropped =
                                            name.schema.as_ref().is_some_and(|s| {
                                                dropped_schema_names.contains(&s.resolve())
                                            });
                                        if schema_dropped {
                                            return false;
                                        }
                                        let tid = self.resolve_relation_id(name);
                                        let resolved = self.local.graph.resolve_rename(&tid);
                                        !all_dropped_relations.contains(resolved)
                                            && !dropped_schema_names.contains(&resolved.schema)
                                    }
                                    PublicationObjectFact::SchemaTables { schema, .. } => {
                                        !dropped_schema_names.contains(schema)
                                    }
                                    _ => true,
                                })
                                .collect(),
                        ),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(flags) = keep_flags
                    && let Some(PublicationOverlay::Present(publication)) =
                        self.local.publications.get_mut(&pub_name)
                    && let PublicationScope::Explicit(objects) = &mut publication.scope
                {
                    let mut idx = 0usize;
                    objects.retain(|_| {
                        let keep = flags.get(idx).copied().unwrap_or(true);
                        idx += 1;
                        keep
                    });
                }
            }

            let prc_should_drop = |tid: &ObjectId| {
                let resolved = self.local.graph.resolve_rename(tid);
                dropped_schema_names.contains(&tid.schema)
                    || dropped_schema_names.contains(&resolved.schema)
                    || all_dropped_relations.contains(resolved)
            };
            if self
                .local
                .publication_rel_columns
                .keys()
                .any(|(_, tid)| prc_should_drop(tid))
            {
                let drop_keys: HashSet<(String, ObjectId)> = self
                    .local
                    .publication_rel_columns
                    .keys()
                    .filter(|(_, tid)| prc_should_drop(tid))
                    .cloned()
                    .collect();
                self.snapshot_publication_rel_columns();
                self.local
                    .publication_rel_columns
                    .retain(|k, _| !drop_keys.contains(k));
            }

            let stats_rels: Vec<ObjectId> =
                self.local
                    .relations
                    .iter()
                    .filter_map(|(id, overlay)| match overlay {
                        RelationOverlay::Present(rel)
                            if !all_dropped_relations.contains(id)
                                && rel.extended_statistics.keys().any(|stat_id| {
                                    dropped_schema_names.contains(&stat_id.schema)
                                }) =>
                        {
                            Some(id.clone())
                        }
                        _ => None,
                    })
                    .collect();
            for rel_id in stats_rels {
                self.snapshot_relation(&rel_id);
                if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&rel_id) {
                    rel.extended_statistics
                        .retain(|stat_id, _| !dropped_schema_names.contains(&stat_id.schema));
                }
            }

            self.snapshot_graph_full();
            let resolution_graph = self.local.graph.clone();
            self.local.graph.retain_edges(|edge| {
                let dependent = resolution_graph.resolve_rename(&edge.dependent);
                let referenced = resolution_graph.resolve_rename(&edge.referenced);
                if all_dropped_relations.contains(dependent)
                    || all_dropped_relations.contains(referenced)
                    || cascade.dropped_indexes.contains(dependent)
                    || dropped_schema_names.contains(&edge.dependent.schema)
                    || dropped_schema_names.contains(&edge.referenced.schema)
                {
                    return false;
                }
                match &edge.kind {
                    DependencyKind::ForeignKey {
                        constraint_name: Some(name),
                        ..
                    } => !cascade
                        .dropped_constraints
                        .contains(&(dependent.clone(), name.clone())),
                    DependencyKind::TriggerOnTable {
                        trigger_id,
                        function_id,
                        ..
                    } => {
                        !dropped_trigger_ids.contains(trigger_id)
                            && !functions_to_drop.contains(function_id)
                    }
                    _ => true,
                }
            });
        } else {
            let has_external_dependents = self.local.graph.edges().iter().any(|edge| {
                self.dependency_edge_is_current(edge)
                    && !matches!(&edge.kind, DependencyKind::RenameTo)
                    && drop_schema.names.contains(&edge.referenced.schema)
                    && !drop_schema.names.contains(&edge.dependent.schema)
            });
            if has_external_dependents {
                return MutationResult::conflict(format!(
                    "schema(s) {:?} have dependent objects outside the schema; use CASCADE",
                    drop_schema.names
                ));
            }
            let has_relation = self.local.relations.iter().any(|(id, overlay)| {
                drop_schema.names.contains(&id.schema)
                    && !matches!(overlay, RelationOverlay::Dropped)
            });
            let has_type = self.local.types.iter().any(|(id, overlay)| {
                drop_schema.names.contains(&id.schema) && !matches!(overlay, TypeOverlay::Dropped)
            });
            let has_sequence = self.local.sequences.iter().any(|(id, overlay)| {
                drop_schema.names.contains(&id.schema)
                    && !matches!(overlay, SequenceOverlay::Dropped)
            });
            let has_function = self.local.functions.iter().any(|(id, overlay)| {
                drop_schema.names.contains(&id.schema)
                    && !matches!(overlay, FunctionOverlay::Dropped)
            });
            let has_trigger = self.local.triggers.iter().any(|(id, overlay)| {
                drop_schema.names.contains(&id.schema)
                    && !matches!(overlay, TriggerOverlay::Dropped)
            });
            let has_extended_stats = self.local.relations.values().any(|overlay| {
                matches!(overlay, RelationOverlay::Present(rel)
                    if rel.extended_statistics.keys().any(|stat_id| drop_schema.names.contains(&stat_id.schema)))
            });
            if has_relation
                || has_type
                || has_sequence
                || has_function
                || has_trigger
                || has_extended_stats
                || self.schema_has_extensibility_objects(&drop_schema.names)
            {
                return MutationResult::conflict(format!(
                    "schema(s) {:?} still contain objects; use CASCADE to drop them",
                    drop_schema.names
                ));
            }
            // The state model deliberately omits several PostgreSQL object
            // families. With RESTRICT, any omitted object can make this
            // statement fail, so an apparently empty modeled namespace is not
            // sufficient evidence to drop the schema exactly.
            return self.unresolved(EvidenceCode::UnmodeledState);
        }
        for name in present_names {
            if drop_schema.cascade {
                self.drop_extensibility_in_schema(&name);
            }
            self.snapshot_schema(&name);
            self.local.schemas.insert(name, SchemaOverlay::Dropped);
        }
        self.snapshot_search_path();
        self.refresh_role_sensitive_search_path();
        MutationResult::Applied
    }
}

use crate::_internal::model::extension::ExtensionOverlay;

impl AnalysisState {
    pub(crate) fn schema_is_present(&self, name: &str) -> bool {
        matches!(
            self.local.schemas.get(name),
            Some(SchemaOverlay::Present(_))
        )
    }

    pub(super) fn schema_lookup(&self, name: &str) -> ObjectLookup {
        match self.local.schemas.get(name) {
            Some(SchemaOverlay::Present(_)) => ObjectLookup::Present,
            Some(SchemaOverlay::Dropped) => ObjectLookup::Tombstone,
            None if self.schema_absence_is_authoritative(name) => {
                ObjectLookup::AuthoritativelyAbsent
            }
            None => ObjectLookup::Unknown,
        }
    }

    pub(super) fn schema_absence_is_authoritative(&self, name: &str) -> bool {
        if matches!(self.local.schemas.get(name), Some(SchemaOverlay::Dropped)) {
            return true;
        }
        self.baseline_available
            && self
                .baseline_coverage
                .has(crate::_internal::db::cache::CatalogFamily::Schemas)
            && self
                .baseline_schemas
                .as_ref()
                .is_none_or(|schemas| schemas.contains(name))
    }

    /// Recompute the effective search path from the session template.
    ///
    /// PostgreSQL silently ignores a path entry that does not name an existing
    /// schema, so the model drops entries it can prove absent and keeps every
    /// other one — a schema it cannot prove anything about stays as an
    /// unresolved placeholder rather than disappearing. Absence is proven by
    /// the schema overlay or, outside a synchronized scope, by the
    /// synchronizer's namespace record. Nothing is tainted here: an unresolved
    /// entry only makes an answer uncertain when a lookup actually resolves
    /// past it (`path_shadows`), which is where the taint belongs.
    pub(crate) fn refresh_role_sensitive_search_path(&mut self) {
        let template = self.local.search_path_template.clone();
        let mut effective: Vec<SearchPathEntry> = Vec::new();
        for entry in template {
            if entry == "$user" {
                if self.local.current_role_known {
                    let role_schema = self.local.current_role.clone();
                    self.push_path_entry(&mut effective, role_schema);
                } else if !effective.contains(&SearchPathEntry::Unresolved(None)) {
                    effective.push(SearchPathEntry::Unresolved(None));
                }
            } else {
                self.push_path_entry(&mut effective, entry);
            }
        }
        self.local.search_path = effective;
    }

    pub(super) fn push_path_entry(&self, effective: &mut Vec<SearchPathEntry>, schema: String) {
        let entry = if is_session_temp_schema(&schema) {
            // The alias names the session's own temporary schema and nothing
            // else, so a path naming it searches nothing until that namespace
            // exists; relation and type lookups add it themselves.
            if !self.temp_namespace_exists() {
                return;
            }
            SearchPathEntry::Schema(schema)
        } else if schema == SYSTEM_CATALOG_SCHEMA {
            // Every database has the system catalog even though sync models no
            // objects inside it; dropping the entry would misstate the search
            // order for what the model does know (operator classes).
            SearchPathEntry::Schema(schema)
        } else if self.schema_is_present(&schema) {
            SearchPathEntry::Schema(schema)
        } else if self.schema_absence_is_authoritative(&schema)
            || self.schema_did_not_exist_at_sync(&schema)
        {
            return;
        } else {
            SearchPathEntry::Unresolved(Some(schema))
        };
        if !effective.contains(&entry) {
            effective.push(entry);
        }
    }

    /// A default-template entry the record omits named no schema at sync
    /// time, so it is provably absent even outside the synchronized scope.
    pub(super) fn schema_did_not_exist_at_sync(&self, name: &str) -> bool {
        self.local
            .source_existing_schemas
            .as_ref()
            .is_some_and(|schemas| !schemas.contains(name))
    }

    pub(super) fn remap_schema_id(id: &mut ObjectId, old_name: &str, new_name: &str) {
        if id.schema == old_name {
            id.schema = new_name.to_string();
        }
    }

    /// Move every modeled identity and reference from the old schema to the new
    /// one. Rename edges keep old names resolvable, and the old schema is marked
    /// dropped.
    pub(super) fn rename_schema_namespace(&mut self, old_name: &str, new_name: &str) {
        self.snapshot_namespace();
        self.snapshot_casts();
        self.local.casts.rewire_schema(old_name, new_name);

        let mut aliases = Vec::new();
        let mut relations = HashMap::new();
        for (mut id, mut overlay) in std::mem::take(&mut self.local.relations) {
            let old_id = id.clone();
            Self::remap_schema_id(&mut id, old_name, new_name);
            if let RelationOverlay::Present(state) = &mut overlay {
                Self::remap_schema_id(&mut state.id, old_name, new_name);
                if let Some(of_type) = &mut state.of_type {
                    Self::remap_schema_id(of_type, old_name, new_name);
                }
                for column in &mut state.columns {
                    if let Some(type_id) = &mut column.type_id {
                        let old_type_id = type_id.clone();
                        Self::remap_schema_id(type_id, old_name, new_name);
                        if *type_id != old_type_id {
                            column.data_type = Some(Self::remapped_type_display(
                                column.data_type.as_deref().unwrap_or_default(),
                                type_id,
                                true,
                            ));
                        }
                    }
                }
                state.extended_statistics = std::mem::take(&mut state.extended_statistics)
                    .into_iter()
                    .map(|(mut stat_id, mut stat)| {
                        Self::remap_schema_id(&mut stat_id, old_name, new_name);
                        Self::remap_schema_id(&mut stat.id, old_name, new_name);
                        (stat_id, stat)
                    })
                    .collect();
            }
            if id != old_id {
                aliases.push((old_id, id.clone()));
            }
            relations.insert(id, overlay);
        }
        self.local.relations = relations;

        let mut types = HashMap::new();
        for (mut id, mut overlay) in std::mem::take(&mut self.local.types) {
            let old_id = id.clone();
            Self::remap_schema_id(&mut id, old_name, new_name);
            if let TypeOverlay::Present(state) = &mut overlay {
                Self::remap_schema_id(&mut state.id, old_name, new_name);
            }
            if id != old_id {
                aliases.push((old_id, id.clone()));
            }
            types.insert(id, overlay);
        }
        self.local.types = types;

        let mut functions = HashMap::new();
        for (mut id, mut overlay) in std::mem::take(&mut self.local.functions) {
            let old_id = id.clone();
            Self::remap_schema_id(&mut id, old_name, new_name);
            if let crate::_internal::model::function::FunctionOverlay::Present(state) = &mut overlay
            {
                Self::remap_schema_id(&mut state.id, old_name, new_name);
                for type_id in state.arg_type_ids.iter_mut().flatten() {
                    Self::remap_schema_id(type_id, old_name, new_name);
                }
                if let Some(type_id) = &mut state.return_type_id {
                    Self::remap_schema_id(type_id, old_name, new_name);
                }
                if let Some(type_id) = &mut state.internal_type_owner {
                    Self::remap_schema_id(type_id, old_name, new_name);
                }
            }
            if id != old_id {
                aliases.push((old_id, id.clone()));
            }
            functions.insert(id, overlay);
        }
        self.local.functions = functions;

        let mut sequences = HashMap::new();
        for (mut id, mut overlay) in std::mem::take(&mut self.local.sequences) {
            let old_id = id.clone();
            Self::remap_schema_id(&mut id, old_name, new_name);
            if let SequenceOverlay::Present(state) = &mut overlay {
                Self::remap_schema_id(&mut state.id, old_name, new_name);
                if let Some((table, _)) = &mut state.owned_by {
                    Self::remap_schema_id(table, old_name, new_name);
                }
            }
            if id != old_id {
                aliases.push((old_id, id.clone()));
            }
            sequences.insert(id, overlay);
        }
        self.local.sequences = sequences;

        let mut triggers = HashMap::new();
        for (mut id, mut overlay) in std::mem::take(&mut self.local.triggers) {
            let old_id = id.clone();
            Self::remap_schema_id(&mut id, old_name, new_name);
            if let TriggerOverlay::Present(state) = &mut overlay {
                Self::remap_schema_id(&mut state.id, old_name, new_name);
                Self::remap_schema_id(&mut state.table_id, old_name, new_name);
            }
            if id != old_id {
                aliases.push((old_id, id.clone()));
            }
            triggers.insert(id, overlay);
        }
        self.local.triggers = triggers;

        for overlay in self.local.publications.values_mut() {
            let crate::_internal::model::replication::PublicationOverlay::Present(publication) =
                overlay
            else {
                continue;
            };
            let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
                &mut publication.scope
            else {
                continue;
            };
            for object in objects {
                match object {
                    crate::_internal::analysis::facts::PublicationObjectFact::Table {
                        name,
                        ..
                    } => {
                        if name
                            .schema
                            .as_ref()
                            .is_some_and(|schema| schema.resolve() == old_name)
                        {
                            name.schema = Some(crate::_internal::ast::identifiers::Ident::new(
                                new_name, true,
                            ));
                        }
                    }
                    crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                        schema,
                        ..
                    } if schema == old_name => *schema = new_name.to_string(),
                    _ => {}
                }
            }
        }

        if self
            .local
            .publication_rel_columns
            .keys()
            .any(|(_, tid)| tid.schema == old_name)
        {
            self.snapshot_publication_rel_columns();
            self.local.publication_rel_columns =
                std::mem::take(&mut self.local.publication_rel_columns)
                    .into_iter()
                    .map(|((pub_name, mut tid), cols)| {
                        if tid.schema == old_name {
                            tid.schema = new_name.to_string();
                        }
                        ((pub_name, tid), cols)
                    })
                    .collect();
        }

        self.local.constraints = std::mem::take(&mut self.local.constraints)
            .into_iter()
            .map(|((mut table, name), mut constraint)| {
                Self::remap_schema_id(&mut table, old_name, new_name);
                Self::remap_schema_id(&mut constraint.table_id, old_name, new_name);
                if let Some(ref mut backing_index) = constraint.backing_index {
                    Self::remap_schema_id(backing_index, old_name, new_name);
                }
                ((table, name), constraint)
            })
            .collect();

        self.local.graph.remap_schema_namespace(old_name, new_name);
        // Collation names are embedded in type and index definitions, so they
        // move with the schema before extension membership is rewritten.
        self.local.collations = self.local.collations.remap_schema(old_name, new_name);
        self.remap_extensibility_schema(old_name, new_name);
        self.local
            .graph
            .remap_index_collation_schema(old_name, new_name);
        for overlay in self.local.extensions.values_mut() {
            let ExtensionOverlay::Present(extension) = overlay else {
                continue;
            };
            if extension.schema.as_deref() == Some(old_name) {
                extension.schema = Some(new_name.to_string());
            }
            extension.members = std::mem::take(&mut extension.members)
                .into_iter()
                .map(|mut member| {
                    if member.kind
                        == crate::_internal::model::extension::ExtensionMemberKind::Schema
                    {
                        if member.id.name == old_name {
                            member.id.name = new_name.to_string();
                        }
                    } else {
                        Self::remap_schema_id(&mut member.id, old_name, new_name);
                    }
                    member
                })
                .collect();
            for config in &mut extension.config_tables {
                Self::remap_schema_id(&mut config.table, old_name, new_name);
            }
        }
        for overlay in self.local.types.values_mut() {
            let TypeOverlay::Present(state) = overlay else {
                continue;
            };
            match &mut state.kind {
                crate::_internal::model::types::TypeKind::Domain {
                    base_type_id,
                    collation_id,
                    ..
                } => {
                    if let Some(id) = base_type_id {
                        Self::remap_schema_id(id, old_name, new_name);
                    }
                    if let Some(id) = collation_id {
                        Self::remap_schema_id(id, old_name, new_name);
                    }
                }
                crate::_internal::model::types::TypeKind::Range {
                    subtype_id,
                    multirange,
                    collation_id,
                    opclass_id,
                    canonical_id,
                    subtype_diff_id,
                    ..
                } => {
                    for id in [
                        subtype_id,
                        multirange,
                        collation_id,
                        opclass_id,
                        canonical_id,
                        subtype_diff_id,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        Self::remap_schema_id(id, old_name, new_name);
                    }
                }
                crate::_internal::model::types::TypeKind::Multirange { range: Some(id) } => {
                    Self::remap_schema_id(id, old_name, new_name)
                }
                crate::_internal::model::types::TypeKind::Composite { fields } => {
                    for field in fields {
                        if let Some(id) = &mut field.data_type_id {
                            Self::remap_schema_id(id, old_name, new_name);
                        }
                        if let Some(id) = &mut field.collation_id {
                            Self::remap_schema_id(id, old_name, new_name);
                        }
                    }
                }
                _ => {}
            }
        }
        for (old_id, new_id) in aliases {
            self.local.graph.add_edge(DependencyEdge::new(
                old_id,
                new_id,
                DependencyKind::RenameTo,
            ));
        }

        let remap_set = |set: &mut HashSet<ObjectId>| {
            *set = std::mem::take(set)
                .into_iter()
                .map(|mut id| {
                    Self::remap_schema_id(&mut id, old_name, new_name);
                    id
                })
                .collect();
        };
        // Both endpoints of a cross-scope edge carry a schema.
        let remap_edges = |set: &mut HashSet<ScopedDependencyEdge>| {
            *set = std::mem::take(set)
                .into_iter()
                .map(|mut edge| {
                    Self::remap_schema_id(&mut edge.scoped, old_name, new_name);
                    if let Some(external) = edge.external.as_mut() {
                        Self::remap_schema_id(external, old_name, new_name);
                    }
                    edge
                })
                .collect();
        };
        remap_set(&mut self.baseline_relations);
        remap_set(&mut self.baseline_indexes);
        remap_set(&mut self.baseline_fk_dependencies);
        remap_set(&mut self.baseline_sequences);
        remap_set(&mut self.baseline_functions);
        remap_edges(&mut self.scoped_external_dependencies);
        self.baseline_foreign_keys = std::mem::take(&mut self.baseline_foreign_keys)
            .into_iter()
            .map(|(mut table, name)| {
                Self::remap_schema_id(&mut table, old_name, new_name);
                (table, name)
            })
            .collect();
        self.baseline_constraints = std::mem::take(&mut self.baseline_constraints)
            .into_iter()
            .map(|(mut table, name)| {
                Self::remap_schema_id(&mut table, old_name, new_name);
                (table, name)
            })
            .collect();
        if let Some(schemas) = &mut self.baseline_schemas
            && schemas.remove(old_name)
        {
            schemas.insert(new_name.to_string());
        }

        if let Some(SchemaOverlay::Present(mut schema)) = self.local.schemas.remove(old_name) {
            schema.name = new_name.to_string();
            self.local
                .schemas
                .insert(new_name.to_string(), SchemaOverlay::Present(schema));
            // A rename proves the old namespace is absent for the rest of the
            // chain. Retain that fact explicitly: removing the entry makes an
            // old name outside a scoped baseline look unknown, which can keep
            // it in search_path and prevent an exact recreate.
            self.local
                .schemas
                .insert(old_name.to_string(), SchemaOverlay::Dropped);
        }
        self.refresh_role_sensitive_search_path();
    }

    pub(super) fn restore_persistent_role_context(&mut self) {
        self.local.current_role = self.local.persistent_current_role.clone();
        self.local.current_role_known = self.local.persistent_current_role_known;
        self.local.session_role = self.local.persistent_session_role.clone();
        self.local.session_role_known = self.local.persistent_session_role_known;
        self.local.search_path_template = self.local.session_search_path_template.clone();
        self.local.lock_timeout.reset_effective_to_session();
        self.local.statement_timeout.reset_effective_to_session();
        self.local
            .idle_in_transaction_session_timeout
            .reset_effective_to_session();
        self.local.transaction_timeout.reset_effective_to_session();
        self.local
            .check_function_bodies
            .reset_effective_to_session();
        self.local.timezone_is_utc.reset_effective_to_session();
        self.local.tx_added_enum_values.clear();
        self.refresh_role_sensitive_search_path();
    }
}
