//! Computes the minimal `PreStateFootprint` needed by lint rules before a [`Mutation`] is applied.
//!
//! Avoids full-catalog clones per statement by identifying only the relations, types, sequences,
//! routines, and index edges that rules inspecting `mutation` can read.

use crate::_internal::analysis::mutations::{
    AlterTableActionMutation, AlterTypeActionMutation, Mutation, ReindexTargetMutation,
};
use crate::_internal::analysis::state::{AnalysisState, CascadeResult, PreStateReadSet, ReadScope};
use std::collections::HashSet;

fn add_relation_ri_footprint(
    state: &AnalysisState,
    table_id: &crate::_internal::ast::identifiers::ObjectId,
    reads: &mut PreStateReadSet,
) {
    reads.relations.insert(table_id.clone());
    for (tid, cname) in state.local.constraints.keys() {
        if tid == table_id {
            reads.constraints.insert((tid.clone(), cname.clone()));
        }
    }
    for edge in state.local.graph.edges() {
        if edge.referenced == *table_id
            && matches!(
                edge.kind,
                crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
            )
        {
            reads.indexes.insert(edge.dependent.clone());
        }
    }
}

fn add_publication_scope_footprint(
    state: &AnalysisState,
    scope: &crate::_internal::analysis::facts::PublicationScope,
    reads: &mut PreStateReadSet,
) {
    match scope {
        crate::_internal::analysis::facts::PublicationScope::AllTables { .. } => {
            reads.relations.require_all();
            reads.sequences.require_all();
            reads.constraints.require_all();
            reads.indexes.require_all();
        }
        crate::_internal::analysis::facts::PublicationScope::Explicit(objects) => {
            add_publication_objects_footprint(state, objects, reads);
        }
    }
}

fn add_publication_objects_footprint(
    state: &AnalysisState,
    objects: &[crate::_internal::analysis::facts::PublicationObjectFact],
    reads: &mut PreStateReadSet,
) {
    let mut needs_schema_scan = false;
    for obj in objects {
        match obj {
            crate::_internal::analysis::facts::PublicationObjectFact::Table { name, .. } => {
                let table_id = state.resolve_relation_id(name);
                add_relation_ri_footprint(state, &table_id, reads);
                for child in state.local.graph.partition_descendants(&table_id) {
                    add_relation_ri_footprint(state, &child, reads);
                }
                for (seq_id, overlay) in &state.local.sequences {
                    if let crate::_internal::model::sequence::SequenceOverlay::Present(seq) =
                        overlay
                        && seq
                            .owned_by
                            .as_ref()
                            .is_some_and(|(tid, _)| tid == &table_id)
                    {
                        reads.sequences.insert(seq_id.clone());
                    }
                }
            }
            crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables { .. }
            | crate::_internal::analysis::facts::PublicationObjectFact::CurrentSchemaShorthand => {
                needs_schema_scan = true;
            }
            crate::_internal::analysis::facts::PublicationObjectFact::Unknown => {}
        }
    }
    if needs_schema_scan {
        reads.relations.require_all();
        reads.sequences.require_all();
        reads.constraints.require_all();
        reads.indexes.require_all();
    }
}

/// Pre-state reads exercised by the rule set for one transition.
///
/// The match is exhaustive so a new mutation forces an explicit footprint
/// decision instead of silently inheriting a narrow snapshot. Whole-family
/// reads use `require_all` when a rule scans every object of that family.
pub(crate) fn for_mutation(
    state: &AnalysisState,
    mutation: &Mutation,
    cascade: Option<&CascadeResult>,
) -> PreStateReadSet {
    let mut reads = PreStateReadSet::none();

    match mutation {
        Mutation::CreateTable(create) => {
            reads.publications.require_all();
            if let Some(parent) = &create.partition_of {
                reads.relations.insert(parent.clone());
                for default in state.default_partitions_of(parent) {
                    reads.relations.insert(default.clone());
                    for relation in state.partition_scan_relations(&default) {
                        reads.relations.insert(relation);
                    }
                }
            }
            for fk in &create.foreign_keys {
                reads.relations.insert(fk.to_table.clone());
            }
        }
        Mutation::AlterTable(alter) => {
            reads.relations.insert(alter.id.clone());
            reads.publications.require_all();
            match &alter.action {
                AlterTableActionMutation::AddColumn { .. } => {
                    for child in state.local.graph.partition_descendants(&alter.id) {
                        reads.relations.insert(child);
                    }
                }
                AlterTableActionMutation::AddForeignKey { to_table, .. } => {
                    reads.relations.insert(to_table.clone());
                }
                AlterTableActionMutation::AttachPartition { child, .. } => {
                    add_relation_ri_footprint(state, child, &mut reads);
                    for relation in state.partition_scan_relations(child) {
                        reads.relations.insert(relation);
                    }
                    for default in state.default_partitions_of(&alter.id) {
                        reads.relations.insert(default.clone());
                        for relation in state.partition_scan_relations(&default) {
                            reads.relations.insert(relation);
                        }
                    }
                }
                AlterTableActionMutation::SetPersistence {
                    persistence: crate::_internal::model::relation::Persistence::Permanent,
                } => {
                    add_relation_ri_footprint(state, &alter.id, &mut reads);
                }
                AlterTableActionMutation::AddPrimaryKeyConstraint { using_index, .. } => {
                    add_relation_ri_footprint(state, &alter.id, &mut reads);
                    if using_index.is_some() {
                        reads.constraints.require_all();
                    }
                }
                AlterTableActionMutation::SetReplicaIdentity { .. } => {
                    add_relation_ri_footprint(state, &alter.id, &mut reads);
                    for child in state.local.graph.partition_descendants(&alter.id) {
                        reads.relations.insert(child);
                    }
                }
                AlterTableActionMutation::DropColumn { .. } => {
                    reads.publication_rel_columns.require_all();
                    add_relation_ri_footprint(state, &alter.id, &mut reads);
                    for child in state.local.graph.partition_descendants(&alter.id) {
                        add_relation_ri_footprint(state, &child, &mut reads);
                    }
                }
                AlterTableActionMutation::SetType { .. } => {
                    reads.publication_rel_columns.require_all();
                    add_relation_ri_footprint(state, &alter.id, &mut reads);
                }
                AlterTableActionMutation::RenameColumn { .. } => {
                    reads.publication_rel_columns.require_all();
                }
                AlterTableActionMutation::AlterConstraint {
                    name: Some(cname),
                    enforced: Some(true),
                    ..
                } => {
                    reads.constraints.insert((alter.id.clone(), cname.clone()));
                    for edge in state.local.graph.edges() {
                        if edge.dependent == alter.id
                            && let crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                                constraint_name: Some(ecname),
                                ..
                            } = &edge.kind
                            && ecname == cname
                        {
                            reads.relations.insert(edge.referenced.clone());
                        }
                    }
                }
                AlterTableActionMutation::DetachPartition { child, .. } => {
                    reads.relations.insert(child.clone());
                }
                AlterTableActionMutation::MergePartitions { sources, target } => {
                    for src in sources {
                        reads.relations.insert(src.clone());
                    }
                    reads.relations.insert(target.clone());
                }
                AlterTableActionMutation::SplitPartition { source, targets } => {
                    reads.relations.insert(source.clone());
                    for t in targets {
                        reads.relations.insert(t.id.clone());
                    }
                }
                AlterTableActionMutation::SetNotNull { .. }
                | AlterTableActionMutation::AddNotNullConstraint {
                    not_valid: false, ..
                } => {
                    for (table_id, name) in state.local.constraints.keys() {
                        if table_id == &alter.id {
                            reads.constraints.insert((table_id.clone(), name.clone()));
                        }
                    }
                }
                AlterTableActionMutation::DropConstraint { name, .. } => {
                    reads.constraints.insert((alter.id.clone(), name.clone()));
                    for edge in state.local.graph.edges() {
                        if edge.dependent == alter.id
                            && let crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                                constraint_name: Some(ecname),
                                ..
                            } = &edge.kind
                            && ecname == name
                        {
                            reads.relations.insert(edge.referenced.clone());
                        }
                    }
                    add_relation_ri_footprint(state, &alter.id, &mut reads);
                    for child in state.local.graph.partition_descendants(&alter.id) {
                        add_relation_ri_footprint(state, &child, &mut reads);
                    }
                }
                _ => {}
            }
        }
        Mutation::CreateIndex(create) => {
            reads.relations.insert(create.table.clone());
            reads.indexes.require_all();
            reads.constraints.require_all();
        }
        Mutation::RefreshMaterializedView(refresh) => {
            reads.relations.insert(refresh.id.clone());
            for referenced in state.local.graph.view_referenced_relations(&refresh.id) {
                reads.relations.insert(referenced);
            }
        }
        Mutation::DropTable(drop) => {
            reads.publications.require_all();
            for id in &drop.ids {
                add_relation_ri_footprint(state, id, &mut reads);
            }
            if let Some(closure) = cascade {
                reads.baseline_foreign_keys =
                    ReadScope::selected(closure.dropped_constraints.iter().cloned());
            }
        }
        Mutation::DropView(drop) => {
            for id in &drop.ids {
                reads.relations.insert(id.clone());
            }
        }
        Mutation::DropMaterializedView(drop) => {
            for id in &drop.ids {
                reads.relations.insert(id.clone());
            }
        }
        Mutation::Truncate(truncate) => {
            reads.publications.require_all();
            for id in state.truncate_affected_relations(truncate) {
                reads.relations.insert(id);
            }
        }
        Mutation::DropIndex(drop) => {
            reads.publications.require_all();
            let mut dropped: HashSet<_> = drop.ids.iter().cloned().collect();
            let mut changed = true;
            while changed {
                changed = false;
                for edge in state.local.graph.edges() {
                    if matches!(
                        edge.kind,
                        crate::_internal::analysis::graph::DependencyKind::IndexPartitionOf
                    ) && dropped.contains(&edge.referenced)
                        && dropped.insert(edge.dependent.clone())
                    {
                        changed = true;
                    }
                }
            }
            reads.indexes = ReadScope::selected(dropped.iter().cloned());
            for edge in state.local.graph.edges_for_dependents(&dropped) {
                if matches!(
                    edge.kind,
                    crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                ) {
                    reads.relations.insert(edge.referenced.clone());
                }
            }
        }
        Mutation::Rename(rename) => {
            reads.publications.require_all();
            reads.relations.insert(rename.old_id.clone());
            reads.types.insert(rename.old_id.clone());
            reads.sequences.insert(rename.old_id.clone());
            reads.indexes.insert(rename.old_id.clone());
        }
        Mutation::Reindex {
            target: Some(target),
            concurrently: false,
        } => match target {
            ReindexTargetMutation::Table(table) => {
                reads.relations.insert(table.clone());
                let mut tables = HashSet::from([table.clone()]);
                tables.extend(state.local.graph.partition_descendants(table));
                for edge in state.local.graph.edges() {
                    if matches!(
                        edge.kind,
                        crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                    ) && tables.contains(&edge.referenced)
                    {
                        reads.indexes.insert(edge.dependent.clone());
                        reads.relations.insert(edge.referenced.clone());
                    }
                }
            }
            ReindexTargetMutation::Index(index) => {
                let indexes = HashSet::from([index.clone()]);
                reads.indexes.insert(index.clone());
                for edge in state.local.graph.edges_for_dependents(&indexes) {
                    if matches!(
                        edge.kind,
                        crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                    ) {
                        reads.relations.insert(edge.referenced.clone());
                    }
                }
            }
            ReindexTargetMutation::Schema(schema) => {
                for edge in state.local.graph.edges() {
                    if matches!(
                        edge.kind,
                        crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                    ) && edge.dependent.schema.as_str() == schema.as_str()
                    {
                        reads.indexes.insert(edge.dependent.clone());
                        reads.relations.insert(edge.referenced.clone());
                    }
                }
            }
            ReindexTargetMutation::Database(_) => {
                for edge in state.local.graph.edges() {
                    if matches!(
                        edge.kind,
                        crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                    ) {
                        reads.indexes.insert(edge.dependent.clone());
                        reads.relations.insert(edge.referenced.clone());
                    }
                }
            }
            ReindexTargetMutation::System(_) => {}
        },
        Mutation::AlterType(alter) => match &alter.action {
            AlterTypeActionMutation::DropAttribute { .. }
            | AlterTypeActionMutation::AlterAttributeType { .. } => {
                reads.relations.require_all();
                reads.types.require_all();
            }
            _ => {
                reads.types.insert(alter.id.clone());
            }
        },
        Mutation::AlterDomain(alter) => {
            reads.types.insert(alter.id.clone());
            for relation in state.relations_using_domain(&alter.id) {
                reads.relations.insert(relation.id.clone());
            }
        }
        Mutation::DropDomain(drop) => {
            for id in &drop.ids {
                reads.types.insert(id.clone());
            }
        }
        Mutation::DropType(drop) => {
            for id in &drop.ids {
                reads.types.insert(id.clone());
            }
        }
        Mutation::AlterSequence(alter) => {
            reads.sequences.insert(alter.id.clone());
            reads.publications.require_all();
        }
        Mutation::CreateSequence(_) => {
            reads.publications.require_all();
        }
        Mutation::DropSequence(drop) => {
            for id in &drop.ids {
                reads.sequences.insert(id.clone());
            }
        }
        Mutation::AlterExtension(alter) => {
            reads.extensions.insert(alter.name.clone());
        }
        Mutation::DropExtension(drop) => {
            for name in &drop.names {
                reads.extensions.insert(name.clone());
            }
        }
        Mutation::CreateFunction(create) if create.or_replace => {
            reads.functions.insert(create.id.clone());
        }
        Mutation::CreateFunction(_) => {}
        Mutation::AlterFunction(alter) => {
            reads.functions.insert(alter.id.clone());
        }
        Mutation::DropFunction(_) => {
            // Drift resolves an unqualified signature after the drop removed
            // the routine, so the searched schema can differ from the
            // pre-transition resolution. Keep the whole family rather than
            // guessing which identity the rule will address.
            reads.functions.require_all();
        }
        Mutation::AlterProcedure(alter) => {
            reads.functions.insert(alter.id.clone());
        }
        Mutation::DropProcedure(_) => {
            reads.functions.require_all();
        }
        Mutation::AlterRoutine(alter) => {
            reads.functions.insert(alter.id.clone());
        }
        Mutation::DropRoutine(_) | Mutation::DropAggregate(_) => {
            reads.functions.require_all();
        }
        Mutation::AlterStatistics(_) | Mutation::DropStatistics(_) => {
            reads.relations.require_all();
        }
        Mutation::CreatePolicy(p) => {
            reads.relations.insert(p.table.clone());
        }
        Mutation::AlterPolicy(p) => {
            reads.relations.insert(p.table.clone());
        }
        Mutation::DropPolicy(p) => {
            reads.relations.insert(p.table.clone());
        }
        Mutation::CreateRule(r) => {
            reads.relations.insert(r.table.clone());
        }
        Mutation::AlterRule(r) => {
            reads.relations.insert(r.table.clone());
        }
        Mutation::DropRule(r) => {
            reads.relations.insert(r.table.clone());
        }
        Mutation::CreateTrigger(t) => {
            reads.relations.insert(t.table.clone());
        }
        Mutation::DropTrigger(t) => {
            reads.relations.insert(t.table.clone());
        }
        Mutation::RenameTrigger(t) => {
            reads.relations.insert(t.table.clone());
        }
        Mutation::ChangeRelationOwner { id, .. } | Mutation::SetColumnDefault { id, .. } => {
            reads.relations.insert(id.clone());
        }
        Mutation::CreateMaterializedView(mv) => {
            for dep in &mv.depends_on {
                reads.relations.insert(dep.clone());
            }
        }
        Mutation::DropOwned(_) => {
            reads.relations.require_all();
        }
        Mutation::SetReloptions { id, .. } | Mutation::ResetReloptions { id, .. } => {
            reads.relations.insert(id.clone());
        }
        Mutation::AlterViewFamily(alter) => {
            reads.relations.insert(alter.id.clone());
            for action in &alter.actions {
                let nested = for_mutation(state, action, cascade);
                reads.merge(nested);
            }
        }
        Mutation::AlterIndex(alter) => {
            reads.indexes.insert(alter.index_id.clone());
            reads.relations.insert(alter.index_id.clone());
            let idx_set = HashSet::from([alter.index_id.clone()]);
            for edge in state.local.graph.edges_for_dependents(&idx_set) {
                if matches!(
                    edge.kind,
                    crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                ) {
                    reads.relations.insert(edge.referenced.clone());
                }
            }
        }
        Mutation::CreateSchema(_)
        | Mutation::AlterSchema(_)
        | Mutation::DropSchema(_)
        | Mutation::CreateView(_)
        | Mutation::AlterDefaultPrivileges(_)
        | Mutation::ReassignOwned(_)
        | Mutation::CreateExtension(_)
        | Mutation::CreateDomain(_)
        | Mutation::CreateType(_)
        | Mutation::RenameType(_)
        | Mutation::RenameDomain(_)
        | Mutation::AlterIndexAllInTablespace(_)
        | Mutation::CommentOnRelation { .. }
        | Mutation::CommentOnColumn { .. }
        | Mutation::CommentOnSchema { .. }
        | Mutation::CommentOnType { .. }
        | Mutation::NoStateChange { .. }
        | Mutation::SearchPath(_)
        | Mutation::TimeoutSetting(_)
        | Mutation::ResetSettings(_)
        | Mutation::CheckTimeouts { .. }
        | Mutation::Sleep { .. }
        | Mutation::SetTransactionMode { .. }
        | Mutation::Discard { .. }
        | Mutation::CheckTxEnumCasts(_)
        | Mutation::BeginTransaction
        | Mutation::CommitTransaction
        | Mutation::CommitAndChain
        | Mutation::RollbackTransaction
        | Mutation::RollbackAndChain
        | Mutation::RollbackToSavepoint(_)
        | Mutation::Savepoint(_)
        | Mutation::ReleaseSavepoint(_)
        | Mutation::CreateProcedure(_)
        | Mutation::CreateAggregate(_)
        | Mutation::AlterAggregate(_)
        | Mutation::CreateSubscription(_)
        | Mutation::AlterSubscription(_)
        | Mutation::CreateRole(_)
        | Mutation::AlterRole(_)
        | Mutation::DropRole(_)
        | Mutation::Grant(_)
        | Mutation::Revoke(_)
        | Mutation::CreateDatabase(_)
        | Mutation::AlterDatabase(_)
        | Mutation::DropDatabase(_)
        | Mutation::SwitchRole { .. }
        | Mutation::Opaque(_)
        | Mutation::Reindex { .. }
        | Mutation::CreateCast(_)
        | Mutation::DropCast(_)
        | Mutation::CreateStatistics(_)
        | Mutation::Analyze(_) => {}
        Mutation::Vacuum {
            is_full: true,
            table_id: Some(id),
            ..
        }
        | Mutation::Repack {
            concurrently: false,
            table_id: Some(id),
            ..
        }
        | Mutation::Cluster(crate::_internal::analysis::mutations::ClusterMutation {
            table: Some(id),
            ..
        }) => {
            reads.relations.insert(id.clone());
            for child in state.local.graph.partition_descendants(id) {
                reads.relations.insert(child);
            }
        }
        Mutation::Cluster(_)
        | Mutation::AlterTriggerExtensionDependency(_)
        | Mutation::CreateAccessMethod(_)
        | Mutation::DropAccessMethod(_)
        | Mutation::CreateTablespace(_)
        | Mutation::AlterTablespace(_)
        | Mutation::DropTablespace(_)
        | Mutation::CreateEventTrigger(_)
        | Mutation::AlterEventTrigger(_)
        | Mutation::DropEventTrigger(_)
        | Mutation::AlterSystem(_)
        | Mutation::Call(_)
        | Mutation::Explain(_)
        | Mutation::Prepare(_)
        | Mutation::Deallocate(_) => {}
        Mutation::Copy(copy) => {
            if let Some(target_id) = &copy.target_id {
                reads.relations.insert(target_id.clone());
            }
        }
        Mutation::LockTable(lt) if lt.mode.blocks_writes() => {
            for target in &lt.targets {
                reads.relations.insert(target.id.clone());
                if !target.only {
                    for child in state.inherited_descendants(&target.id) {
                        reads.relations.insert(child);
                    }
                    for child in state.local.graph.partition_descendants(&target.id) {
                        reads.relations.insert(child);
                    }
                }
            }
        }
        Mutation::LockTable(_)
        | Mutation::Vacuum { .. }
        | Mutation::Repack { .. }
        | Mutation::Wait
        | Mutation::ValidateGuc { .. } => {}
        Mutation::CreatePublication(p) => {
            add_publication_scope_footprint(state, &p.scope, &mut reads);
        }
        Mutation::AlterPublication(p) => {
            reads.publications.insert(p.name.clone());
            match &p.action {
                crate::_internal::analysis::facts::AlterPublicationActionFact::AddObjects(
                    objects,
                ) => {
                    add_publication_objects_footprint(state, objects, &mut reads);
                }
                crate::_internal::analysis::facts::AlterPublicationActionFact::SetObjects(
                    scope,
                ) => {
                    add_publication_scope_footprint(state, scope, &mut reads);
                }
                crate::_internal::analysis::facts::AlterPublicationActionFact::SetOptions(_) => {
                    if let Some(
                        crate::_internal::model::replication::PublicationOverlay::Present(
                            pub_state,
                        ),
                    ) = state.local.publications.get(&p.name)
                    {
                        add_publication_scope_footprint(state, &pub_state.scope, &mut reads);
                    }
                }
                _ => {}
            }
        }
        Mutation::DropPublication(p) => {
            for name in &p.names {
                reads.publications.insert(name.clone());
            }
            reads.subscriptions.require_all();
        }
        Mutation::DropSubscription(s) => {
            reads.subscriptions.insert(s.name.clone());
        }
        Mutation::Dml(dml) => {
            reads.publications.require_all();
            let mut ri_targets: HashSet<crate::_internal::ast::identifiers::ObjectId> =
                HashSet::from([dml.target_id.clone()]);
            for child in state.local.graph.partition_descendants(&dml.target_id) {
                ri_targets.insert(child);
            }
            for tid in &ri_targets {
                reads.relations.insert(tid.clone());
            }
            for (table_id, name) in state.local.constraints.keys() {
                if ri_targets.contains(table_id) {
                    reads.constraints.insert((table_id.clone(), name.clone()));
                }
            }
            for edge in state.local.graph.edges() {
                if matches!(
                    edge.kind,
                    crate::_internal::analysis::graph::DependencyKind::IndexOnRelation { .. }
                ) && ri_targets.contains(&edge.referenced)
                {
                    reads.indexes.insert(edge.dependent.clone());
                }
            }
            for src_id in &dml.insert_source_relations {
                reads.relations.insert(src_id.clone());
                for child in state.local.graph.partition_descendants(src_id) {
                    reads.relations.insert(child);
                }
            }
            let can_cascade_or_check_parent_fk = matches!(
                dml.kind,
                crate::_internal::analysis::facts::DmlKind::Delete
                    | crate::_internal::analysis::facts::DmlKind::Update
                    | crate::_internal::analysis::facts::DmlKind::Merge
            ) || dml.on_conflict.as_ref().is_some_and(|oc| {
                matches!(
                    oc.action,
                    crate::_internal::analysis::facts::DmlConflictActionFact::DoUpdate { .. }
                )
            });

            if !can_cascade_or_check_parent_fk {
                for edge in state.local.graph.edges() {
                    match &edge.kind {
                        crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                            ..
                        } if edge.referenced == dml.target_id => {
                            reads.indexes.insert(edge.dependent.clone());
                        }
                        crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                            ..
                        } if ri_targets.contains(&edge.referenced) => {
                            reads.relations.insert(edge.dependent.clone());
                        }
                        crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                            ..
                        } if ri_targets.contains(&edge.dependent) => {
                            reads.relations.insert(edge.referenced.clone());
                        }
                        _ => {}
                    }
                }
            } else {
                let mut indexes_by_rel = std::collections::HashMap::<
                    crate::_internal::ast::identifiers::ObjectId,
                    Vec<crate::_internal::ast::identifiers::ObjectId>,
                >::new();
                let mut fk_children_by_parent = std::collections::HashMap::<
                    crate::_internal::ast::identifiers::ObjectId,
                    Vec<(crate::_internal::ast::identifiers::ObjectId, Option<String>)>,
                >::new();
                for edge in state.local.graph.edges() {
                    match &edge.kind {
                        crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                            ..
                        } => {
                            indexes_by_rel
                                .entry(edge.referenced.clone())
                                .or_default()
                                .push(edge.dependent.clone());
                        }
                        crate::_internal::analysis::graph::DependencyKind::ForeignKey {
                            constraint_name,
                            ..
                        } => {
                            fk_children_by_parent
                                .entry(edge.referenced.clone())
                                .or_default()
                                .push((edge.dependent.clone(), constraint_name.clone()));
                        }
                        _ => {}
                    }
                }
                let mut visited = HashSet::from([dml.target_id.clone()]);
                let mut queue = std::collections::VecDeque::from([dml.target_id.clone()]);
                for child in state.local.graph.partition_descendants(&dml.target_id) {
                    if visited.insert(child.clone()) {
                        queue.push_back(child);
                    }
                }
                while let Some(curr) = queue.pop_front() {
                    if let Some(idxs) = indexes_by_rel.get(&curr) {
                        for idx_id in idxs {
                            reads.indexes.insert(idx_id.clone());
                        }
                    }
                    if let Some(children) = fk_children_by_parent.get(&curr) {
                        for (child_id, cname) in children {
                            reads.relations.insert(child_id.clone());
                            if let Some(cname) = cname {
                                reads.constraints.insert((child_id.clone(), cname.clone()));
                            }
                            if visited.insert(child_id.clone()) {
                                queue.push_back(child_id.clone());
                            }
                        }
                    }
                }
            }
        }
        Mutation::CreateForeignTable { table, .. } => {
            if let Mutation::CreateTable(spec) = table.as_ref() {
                reads.relations.insert(spec.id.clone());
                if let Some(parent) = &spec.partition_of {
                    reads.relations.insert(parent.clone());
                }
                for parent in &spec.inherits {
                    reads.relations.insert(parent.clone());
                }
            }
        }
        Mutation::AlterForeignTable { target, .. } => {
            reads.relations.insert(target.clone());
        }
        Mutation::DropForeignTable { targets, .. } => {
            for id in targets {
                reads.relations.insert(id.clone());
            }
        }
        Mutation::CreateLanguage(_)
        | Mutation::AlterLanguage(_)
        | Mutation::DropLanguage(_)
        | Mutation::CreateTransform(_)
        | Mutation::DropTransform(_)
        | Mutation::CreateOperator(_)
        | Mutation::AlterOperator(_)
        | Mutation::DropOperator(_)
        | Mutation::CreateOperatorFamily(_)
        | Mutation::AlterOperatorFamily(_)
        | Mutation::DropOperatorFamily(_)
        | Mutation::CreateOperatorClass(_)
        | Mutation::AlterOperatorClass(_)
        | Mutation::DropOperatorClass(_)
        | Mutation::CreateCollation(_)
        | Mutation::AlterCollation(_)
        | Mutation::DropCollation(_)
        | Mutation::CreateConversion(_)
        | Mutation::AlterConversion(_)
        | Mutation::DropConversion(_)
        | Mutation::CreateTextSearch(_)
        | Mutation::AlterTextSearch(_)
        | Mutation::DropTextSearch(_)
        | Mutation::CreateForeignDataWrapper(_)
        | Mutation::AlterForeignDataWrapper(_)
        | Mutation::DropForeignDataWrapper(_)
        | Mutation::CreateServer(_)
        | Mutation::AlterServer(_)
        | Mutation::DropServer(_)
        | Mutation::CreateUserMapping(_)
        | Mutation::AlterUserMapping(_)
        | Mutation::DropUserMapping(_)
        | Mutation::ImportForeignSchema(_)
        | Mutation::CommentOnConstraint { .. }
        | Mutation::CommentOnFunction { .. }
        | Mutation::AlterMaterializedViewExtensionDependency { .. } => {}
    }

    reads
}
