//! Selective pre-statement state snapshot ([`PreState`]) captured for rule evaluation.
//!
//! Copies only the catalog slices that a statement's `PreStateFootprint` can inspect so lint
//! rules see exact pre-mutation state without cloning the entire catalog on every statement.

use super::*;

/// Which entries of one catalog family the current transition can read.
///
/// `None` clears the family so a reused snapshot cannot leak data from an
/// earlier mutation. Rule code sees the resulting maps unchanged; the scope only
/// controls how much of the live state is copied into them.
#[derive(Clone, Debug)]
pub(crate) enum ReadScope<K> {
    None,
    Selected(HashSet<K>),
    All,
}

// Deriving Default would require K: Default, which the key types do not
// implement even though the default variant carries no key.
#[allow(clippy::derivable_impls)]
impl<K> Default for ReadScope<K> {
    fn default() -> Self {
        Self::None
    }
}

impl<K> ReadScope<K>
where
    K: Eq + std::hash::Hash,
{
    pub(crate) fn selected(ids: impl IntoIterator<Item = K>) -> Self {
        Self::Selected(ids.into_iter().collect())
    }

    pub(crate) fn insert(&mut self, id: K) {
        match self {
            Self::None => *self = Self::Selected(HashSet::from([id])),
            Self::Selected(ids) => {
                ids.insert(id);
            }
            Self::All => {}
        }
    }

    pub(crate) fn require_all(&mut self) {
        *self = Self::All;
    }

    pub(crate) fn merge(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::All, _) | (_, Self::None) => {}
            (_, Self::All) => *self = Self::All,
            (Self::None, other) => *self = other,
            (Self::Selected(dst), Self::Selected(src)) => dst.extend(src),
        }
    }
}

/// The pre-state footprint of one transition.
///
/// Rules read pre-state through keyed lookups and a few whole-family scans.
/// This records exactly which families and keys those reads can touch, so the
/// engine does not rebuild the entire modeled catalog before every mutation.
#[derive(Clone, Debug, Default)]
pub(crate) struct PreStateReadSet {
    pub relations: ReadScope<ObjectId>,
    pub functions: ReadScope<ObjectId>,
    pub roles: ReadScope<ObjectId>,
    pub publications: ReadScope<String>,
    pub publication_rel_columns: ReadScope<(String, ObjectId)>,
    pub subscriptions: ReadScope<String>,
    pub sequences: ReadScope<ObjectId>,
    pub extensions: ReadScope<String>,
    pub types: ReadScope<ObjectId>,
    pub indexes: ReadScope<ObjectId>,
    pub constraints: ReadScope<(ObjectId, String)>,
    pub baseline_foreign_keys: ReadScope<(ObjectId, String)>,
}

impl PreStateReadSet {
    pub(crate) fn none() -> Self {
        Self::default()
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.relations.merge(other.relations);
        self.functions.merge(other.functions);
        self.roles.merge(other.roles);
        self.publications.merge(other.publications);
        self.publication_rel_columns
            .merge(other.publication_rel_columns);
        self.subscriptions.merge(other.subscriptions);
        self.sequences.merge(other.sequences);
        self.extensions.merge(other.extensions);
        self.types.merge(other.types);
        self.indexes.merge(other.indexes);
        self.constraints.merge(other.constraints);
        self.baseline_foreign_keys
            .merge(other.baseline_foreign_keys);
    }

    #[cfg(test)]
    pub(crate) fn full() -> Self {
        Self {
            relations: ReadScope::All,
            functions: ReadScope::All,
            roles: ReadScope::All,
            publications: ReadScope::All,
            publication_rel_columns: ReadScope::All,
            subscriptions: ReadScope::All,
            sequences: ReadScope::All,
            extensions: ReadScope::All,
            types: ReadScope::All,
            indexes: ReadScope::All,
            constraints: ReadScope::All,
            baseline_foreign_keys: ReadScope::All,
        }
    }
}

#[derive(Default)]
struct RelationColumnProvenance {
    present: Option<Vec<String>>,
    created: HashMap<String, bool>,
    dropped: HashMap<String, bool>,
}

impl RelationColumnProvenance {
    /// Reconcile the simulated state with the relation state before one
    /// mutation, inferring additions, drops, and same-position renames.
    fn observe_snapshot(&mut self, previous: &Option<RelationOverlay>) {
        let next_columns: Vec<String> = match previous {
            Some(RelationOverlay::Present(relation)) => relation
                .columns
                .iter()
                .map(|column| column.name.clone())
                .collect(),
            // The relation was absent or tombstoned, so this mutation
            // recreated it; every column in the following state is new.
            None | Some(RelationOverlay::Dropped) => {
                self.present = Some(Vec::new());
                self.created.clear();
                self.dropped.clear();
                return;
            }
        };

        match self.present.take() {
            None => {
                for name in &next_columns {
                    self.created.insert(name.clone(), false);
                }
            }
            Some(previous_columns) => {
                let removed: Vec<&String> = previous_columns
                    .iter()
                    .filter(|name| !next_columns.contains(name))
                    .collect();
                let added: Vec<&String> = next_columns
                    .iter()
                    .filter(|name| !previous_columns.contains(name))
                    .collect();

                for name in removed {
                    self.dropped
                        .insert(name.clone(), self.created.remove(name).unwrap_or(false));
                }
                for name in added {
                    self.created.insert(name.clone(), true);
                }
            }
        }

        self.present = Some(next_columns);
    }

    fn apply_rename(&mut self, old_name: &str, new_name: &str) {
        let was_created = self.created.remove(old_name).unwrap_or(false);
        self.created.insert(new_name.to_string(), was_created);
        if let Some(present) = self.present.as_mut() {
            for name in present.iter_mut() {
                if name == old_name {
                    *name = new_name.to_string();
                }
            }
        }
    }

    fn was_created(&self, column: &str) -> bool {
        if let Some(created) = self.created.get(column).copied() {
            return created;
        }
        if let Some(created) = self.dropped.get(column).copied() {
            return created;
        }
        // A column absent from both maps when the relation's pre-transaction
        // column list was observed was added and dropped in the same compound
        // ALTER TABLE statement (which records one pre-statement snapshot).
        self.present.is_some()
    }
}

impl AnalysisState {
    pub(crate) fn column_was_added_in_transaction(
        &self,
        table_id: &ObjectId,
        column: &str,
    ) -> bool {
        if self.local.transactions.is_empty() {
            return false;
        }

        // Replay pre-mutation snapshots chronologically, moving each relation's
        // provenance with its rename. The id is not stable: `ALTER TABLE ...
        // RENAME TO` (or a schema move) changes it mid-transaction, and a later
        // table may reuse the old name.
        let mut relations: HashMap<ObjectId, RelationColumnProvenance> = HashMap::new();
        for frame in &self.local.transactions {
            for change in &frame.undo_log {
                match change {
                    StateChange::RelationSnapshot { id, previous } => {
                        relations
                            .entry(id.clone())
                            .or_default()
                            .observe_snapshot(previous.as_ref());
                    }
                    StateChange::RelationRename { old_id, new_id, .. } => {
                        let moved = relations.remove(old_id).unwrap_or_default();
                        relations.insert(new_id.clone(), moved);
                    }
                    StateChange::ColumnRename {
                        table_id: renamed_table,
                        old_name,
                        new_name,
                    } => {
                        relations
                            .entry(renamed_table.clone())
                            .or_default()
                            .apply_rename(old_name, new_name);
                    }
                    _ => {}
                }
            }
        }

        if let Some(relation) = relations.get_mut(table_id) {
            relation.observe_snapshot(&self.local.relations.get(table_id).cloned());
        }

        relations
            .get(table_id)
            .is_some_and(|relation| relation.was_created(column))
    }

    #[cfg(test)]
    pub(crate) fn capture_pre_state(&self) -> PreState {
        let mut pre_state = PreState::default();
        self.capture_pre_state_into(&mut pre_state, &PreStateReadSet::full());
        pre_state
    }

    /// Copy the catalog families a rule reads into `pre_state`.
    pub(crate) fn capture_pre_state_into(&self, pre_state: &mut PreState, reads: &PreStateReadSet) {
        let PreState {
            relations,
            functions,
            roles,
            publications,
            publication_rel_columns,
            subscriptions,
            sequences,
            extensions,
            types,
            indexes,
            constraints,
            baseline_foreign_keys,
            baseline_constraints,
            foreign_key_targets,
        } = pre_state;

        sync_selected_map(
            relations,
            &self.local.relations,
            &reads.relations,
            |overlay| match overlay {
                RelationOverlay::Present(state) => Some(state),
                RelationOverlay::Dropped => None,
            },
        );
        // PostgreSQL stores reltuples = 0 on partitioned parent tables in pg_class;
        // aggregate known leaf partition row counts when the parent has 0 rows.
        let partitioned_adjustments: Vec<(ObjectId, u64)> = relations
            .iter()
            .filter_map(|(id, rel)| {
                if rel.partition_type.is_some()
                    && rel.estimated_rows == Some(0)
                    && !self.local.graph.partitions_of(id).is_empty()
                {
                    let sum: u64 = self
                        .partition_scan_relations(id)
                        .into_iter()
                        .filter(|leaf_id| leaf_id != id)
                        .filter_map(|leaf_id| match self.local.relations.get(&leaf_id) {
                            Some(RelationOverlay::Present(leaf)) => leaf.estimated_rows,
                            _ => None,
                        })
                        .sum();
                    (sum > 0).then_some((id.clone(), sum))
                } else {
                    None
                }
            })
            .collect();
        for (id, sum) in partitioned_adjustments {
            if let Some(rel) = relations.get_mut(&id) {
                rel.estimated_rows = Some(sum);
            }
        }
        sync_selected_map(
            functions,
            &self.local.functions,
            &reads.functions,
            |overlay| match overlay {
                crate::_internal::model::function::FunctionOverlay::Present(state) => Some(state),
                crate::_internal::model::function::FunctionOverlay::Dropped => None,
            },
        );
        sync_selected_map(
            roles,
            &self.local.roles,
            &reads.roles,
            |overlay| match overlay {
                crate::_internal::model::role::RoleOverlay::Present(state) => Some(state),
                crate::_internal::model::role::RoleOverlay::Dropped => None,
            },
        );
        sync_selected_map(
            publications,
            &self.local.publications,
            &reads.publications,
            |overlay| match overlay {
                crate::_internal::model::replication::PublicationOverlay::Present(state) => {
                    Some(state)
                }
                crate::_internal::model::replication::PublicationOverlay::Dropped => None,
            },
        );
        publication_rel_columns.clear();
        match &reads.publication_rel_columns {
            ReadScope::None => {}
            ReadScope::Selected(keys) => {
                for key in keys {
                    if let Some(cols) = self.local.publication_rel_columns.get(key) {
                        publication_rel_columns.insert(key.clone(), cols.clone());
                    }
                }
            }
            ReadScope::All => {
                for (key, cols) in &self.local.publication_rel_columns {
                    publication_rel_columns.insert(key.clone(), cols.clone());
                }
            }
        }
        sync_selected_map(
            subscriptions,
            &self.local.subscriptions,
            &reads.subscriptions,
            |overlay| match overlay {
                crate::_internal::model::replication::SubscriptionOverlay::Present(state) => {
                    Some(state)
                }
                crate::_internal::model::replication::SubscriptionOverlay::Dropped => None,
            },
        );
        sync_selected_map(
            sequences,
            &self.local.sequences,
            &reads.sequences,
            |overlay| match overlay {
                SequenceOverlay::Present(state) => Some(state),
                SequenceOverlay::Dropped => None,
            },
        );
        sync_selected_map(
            extensions,
            &self.local.extensions,
            &reads.extensions,
            |overlay| match overlay {
                crate::_internal::model::extension::ExtensionOverlay::Present(state) => Some(state),
                crate::_internal::model::extension::ExtensionOverlay::Dropped => None,
            },
        );
        sync_selected_map(
            types,
            &self.local.types,
            &reads.types,
            |overlay| match overlay {
                TypeOverlay::Present(state) => Some(state),
                TypeOverlay::Dropped => None,
            },
        );

        match &reads.indexes {
            ReadScope::None => indexes.clear(),
            ReadScope::Selected(ids) => {
                indexes.clear();
                indexes.extend(
                    self.local
                        .graph
                        .edges_for_dependents(ids)
                        .filter(|edge| matches!(edge.kind, DependencyKind::IndexOnRelation { .. }))
                        .cloned(),
                );
            }
            ReadScope::All => {
                let mut index = 0;
                for edge in self
                    .local
                    .graph
                    .edges()
                    .iter()
                    .filter(|edge| matches!(edge.kind, DependencyKind::IndexOnRelation { .. }))
                {
                    if let Some(existing) = indexes.get_mut(index) {
                        if existing != edge {
                            existing.clone_from(edge);
                        }
                    } else {
                        indexes.push(edge.clone());
                    }
                    index += 1;
                }
                indexes.truncate(index);
            }
        }

        sync_selected_map(
            constraints,
            &self.local.constraints,
            &reads.constraints,
            |constraint| Some(constraint),
        );

        match &reads.baseline_foreign_keys {
            ReadScope::None => baseline_foreign_keys.clear(),
            ReadScope::Selected(pairs) => {
                baseline_foreign_keys.clear();
                baseline_foreign_keys.extend(
                    pairs
                        .iter()
                        .filter(|pair| self.baseline_foreign_keys.contains(*pair))
                        .cloned(),
                );
            }
            ReadScope::All => baseline_foreign_keys.clone_from(&self.baseline_foreign_keys),
        }

        match &reads.constraints {
            ReadScope::None => {
                baseline_constraints.clear();
                foreign_key_targets.clear();
            }
            ReadScope::Selected(pairs) => {
                baseline_constraints.clear();
                baseline_constraints.extend(
                    pairs
                        .iter()
                        .filter(|pair| self.baseline_constraints.contains(*pair))
                        .cloned(),
                );
                foreign_key_targets.clear();
                for edge in self.local.graph.edges() {
                    if let DependencyKind::ForeignKey {
                        constraint_name: Some(name),
                        ..
                    } = &edge.kind
                    {
                        let key = (edge.dependent.clone(), name.clone());
                        if pairs.contains(&key) {
                            foreign_key_targets.insert(key, edge.referenced.clone());
                        }
                    }
                }
            }
            ReadScope::All => {
                baseline_constraints.clone_from(&self.baseline_constraints);
                foreign_key_targets.clear();
                for edge in self.local.graph.edges() {
                    if let DependencyKind::ForeignKey {
                        constraint_name: Some(name),
                        ..
                    } = &edge.kind
                    {
                        foreign_key_targets.insert(
                            (edge.dependent.clone(), name.clone()),
                            edge.referenced.clone(),
                        );
                    }
                }
            }
        }
    }
}

fn sync_selected_map<K, V, O, F>(
    target: &mut HashMap<K, V>,
    source: &HashMap<K, O>,
    scope: &ReadScope<K>,
    present: F,
) where
    K: Clone + Eq + std::hash::Hash,
    V: Clone + PartialEq,
    F: for<'a> Fn(&'a O) -> Option<&'a V> + Copy,
{
    match scope {
        ReadScope::None => target.clear(),
        ReadScope::All => sync_present_map(target, source, present),
        ReadScope::Selected(ids) => {
            // Update in place so untouched entries keep their allocation, and
            // prune keys outside the new scope before inserting fresh values.
            target.retain(|key, _| ids.contains(key));
            target.reserve(ids.len().saturating_sub(target.len()));
            for id in ids {
                match source.get(id).and_then(present) {
                    Some(value) => {
                        if let Some(existing) = target.get_mut(id) {
                            if existing != value {
                                existing.clone_from(value);
                            }
                        } else {
                            target.insert(id.clone(), value.clone());
                        }
                    }
                    None => {
                        target.remove(id);
                    }
                }
            }
        }
    }
}
