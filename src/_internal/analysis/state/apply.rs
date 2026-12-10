//! Top-level state-machine dispatcher ([`AnalysisState::apply`]).
//!
//! Routes each resolved [`Mutation`] to its domain handler, enforces transaction-aborted
//! blocking (`current transaction is aborted, commands ignored until end of transaction block`),
//! and rolls back partial state changes whenever a statement fails with a conflict.

use super::*;
use crate::_internal::analysis::mutations::AlterTableActionMutation;

impl AnalysisState {
    /// Returns `true` when an `ALTER TABLE` action acquires a table lock strong enough
    /// (`SHARE`, `SHARE ROW EXCLUSIVE`, or `ACCESS EXCLUSIVE`) to block concurrent reads or writes
    /// for the rest of the transaction.
    pub(crate) fn alter_table_action_takes_strong_lock(action: &AlterTableActionMutation) -> bool {
        !matches!(
            action,
            AlterTableActionMutation::ValidateConstraint { .. }
                | AlterTableActionMutation::SetStatistics { .. }
                | AlterTableActionMutation::SetTableOptions { .. }
                | AlterTableActionMutation::ResetTableOptions { .. }
                | AlterTableActionMutation::SetColumnOptions { .. }
                | AlterTableActionMutation::ResetColumnOptions { .. }
                | AlterTableActionMutation::DetachPartition {
                    mode: crate::_internal::analysis::facts::DetachPartitionMode::Concurrently
                        | crate::_internal::analysis::facts::DetachPartitionMode::Finalize,
                    ..
                }
        )
    }
    /// Apply one mutation, aborting the enclosing transaction on conflict. The
    /// dependency-index invariant is checked in debug builds.
    pub(crate) fn apply(
        &mut self,
        mutation: &Mutation,
        precomputed_cascade: Option<&CascadeResult>,
    ) -> MutationResult {
        if self.local.transaction_aborted
            && !matches!(
                mutation,
                Mutation::CommitTransaction
                    | Mutation::CommitAndChain
                    | Mutation::RollbackTransaction
                    | Mutation::RollbackAndChain
                    | Mutation::RollbackToSavepoint(_)
            )
        {
            return MutationResult::NotExecuted;
        }

        let drop_index_tables: Vec<ObjectId> = match mutation {
            Mutation::DropIndex(di) if !di.concurrently && self.in_transaction() => di
                .ids
                .iter()
                .filter_map(|idx_id| {
                    self.local.graph.edges().iter().find_map(|edge| {
                        (matches!(edge.kind, DependencyKind::IndexOnRelation { .. })
                            && edge.dependent == *idx_id)
                            .then(|| edge.referenced.clone())
                    })
                })
                .collect(),
            _ => Vec::new(),
        };
        let result = self.apply_inner(mutation, precomputed_cascade);
        if matches!(result, MutationResult::Conflict(_)) && !self.local.transactions.is_empty() {
            self.local.transaction_aborted = true;
        } else if matches!(
            result,
            MutationResult::Applied | MutationResult::Unresolved(_)
        ) && self.in_transaction()
        {
            match mutation {
                Mutation::AlterTable(alter)
                    if Self::alter_table_action_takes_strong_lock(&alter.action) =>
                {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: alter.id.clone(),
                        is_dml: false,
                    });
                }
                Mutation::DropTable(dt) => {
                    for id in &dt.ids {
                        self.local.push_undo(StateChange::TransactionTableActivity {
                            id: id.clone(),
                            is_dml: false,
                        });
                    }
                }
                Mutation::Reindex {
                    target:
                        Some(crate::_internal::analysis::mutations::ReindexTargetMutation::Table(id)),
                    concurrently: false,
                } => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: id.clone(),
                        is_dml: false,
                    });
                }
                Mutation::RefreshMaterializedView(rmv) if !rmv.concurrently => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: rmv.id.clone(),
                        is_dml: false,
                    });
                }
                Mutation::CreateIndex(ci) if !ci.concurrently => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: ci.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::DropIndex(di) if !di.concurrently => {
                    for table_id in drop_index_tables {
                        self.local.push_undo(StateChange::TransactionTableActivity {
                            id: table_id,
                            is_dml: false,
                        });
                    }
                }
                Mutation::CreateTrigger(t) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: t.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::DropTrigger(t) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: t.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::RenameTrigger(t) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: t.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::CreatePolicy(p) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: p.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::AlterPolicy(p) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: p.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::DropPolicy(p) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: p.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::CreateRule(r) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: r.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::AlterRule(r) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: r.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::DropRule(r) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: r.table.clone(),
                        is_dml: false,
                    });
                }
                Mutation::Truncate(tr) => {
                    for target in &tr.targets {
                        self.local.push_undo(StateChange::TransactionTableActivity {
                            id: target.id.clone(),
                            is_dml: false,
                        });
                    }
                }
                Mutation::LockTable(lt) if lt.mode.blocks_writes() => {
                    for target in &lt.targets {
                        self.local.push_undo(StateChange::TransactionTableActivity {
                            id: target.id.clone(),
                            is_dml: false,
                        });
                        if !target.only {
                            for desc in self
                                .inherited_descendants(&target.id)
                                .into_iter()
                                .chain(self.local.graph.partition_descendants(&target.id))
                            {
                                self.local.push_undo(StateChange::TransactionTableActivity {
                                    id: desc,
                                    is_dml: false,
                                });
                            }
                        }
                    }
                }
                Mutation::Cluster(crate::_internal::analysis::mutations::ClusterMutation {
                    table: Some(id),
                    ..
                }) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: id.clone(),
                        is_dml: false,
                    });
                    for desc in self.local.graph.partition_descendants(id) {
                        self.local.push_undo(StateChange::TransactionTableActivity {
                            id: desc,
                            is_dml: false,
                        });
                    }
                }
                Mutation::Rename(rename) => {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: rename.old_id.clone(),
                        is_dml: false,
                    });
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id: rename.new_id.clone(),
                        is_dml: false,
                    });
                }
                _ => {}
            }
        }
        // Keep the derived dependency indexes inside their invariant boundary
        // while the state-delta migration is in progress. This is debug-only
        // and therefore does not add release overhead, but catches a missed
        // invalidation immediately after the transition that caused it.
        debug_assert!(self.local.graph.indexes_are_valid());
        result
    }

    /// Dispatches a single [`Mutation`] to its domain-specific handler (`apply_create_table`,
    /// `apply_alter_table`, `apply_dml`, etc.) and returns whether the transition succeeded or conflicted.
    pub(super) fn apply_inner(
        &mut self,
        mutation: &Mutation,
        precomputed_cascade: Option<&CascadeResult>,
    ) -> MutationResult {
        match mutation {
            Mutation::CreateSchema(create_schema) => self.apply_create_schema(create_schema),
            Mutation::AlterSchema(alter_schema) => self.apply_alter_schema(alter_schema),
            Mutation::DropSchema(drop_schema) => self.apply_drop_schema(drop_schema),
            Mutation::DropTable(drop) => self.apply_drop_table(drop, precomputed_cascade),
            Mutation::CreateTable(create) => self.apply_create_table(create),
            Mutation::CreateView(create) => self.apply_create_view(create),
            Mutation::CreateMaterializedView(create) => self.apply_create_materialized_view(create),
            Mutation::RefreshMaterializedView(refresh) => {
                self.apply_refresh_materialized_view(refresh)
            }
            Mutation::AlterViewFamily(alter) => self.apply_alter_view_family(alter),
            Mutation::CreateIndex(create) => self.apply_create_index(create),
            Mutation::CreatePolicy(create_policy) => self.apply_create_policy(create_policy),
            Mutation::AlterPolicy(alter_policy) => self.apply_alter_policy(alter_policy),
            Mutation::DropPolicy(drop_policy) => self.apply_drop_policy(drop_policy),
            Mutation::CreateRule(create_rule) => self.apply_create_rule(create_rule),
            Mutation::AlterRule(alter_rule) => self.apply_alter_rule(alter_rule),
            Mutation::DropRule(drop_rule) => self.apply_drop_rule(drop_rule),
            Mutation::CreateTrigger(create_trigger) => self.apply_create_trigger(create_trigger),
            Mutation::DropTrigger(drop_trigger) => self.apply_drop_trigger(drop_trigger),
            Mutation::RenameTrigger(rename_trigger) => self.apply_rename_trigger(rename_trigger),
            Mutation::AlterTable(alter) => self.apply_alter_table(alter),
            Mutation::CreateType(create) => self.apply_create_type(create),
            Mutation::RenameType(rename) => self.apply_rename_type(rename),
            Mutation::AlterType(alter) => self.apply_alter_type(alter),
            Mutation::CreateExtension(create) => self.apply_create_extension(create),
            Mutation::AlterExtension(alter) => self.apply_alter_extension(alter),
            Mutation::DropExtension(drop) => self.apply_drop_extension(drop),
            Mutation::CreateDomain(create) => self.apply_create_domain(create),
            Mutation::AlterDomain(alter) => self.apply_alter_domain(alter),
            Mutation::DropDomain(drop) => self.apply_drop_domain(drop),
            Mutation::RenameDomain(rename) => self.apply_rename_domain(rename),
            Mutation::DropType(drop) => self.apply_drop_type(drop),
            Mutation::CreateSequence(create) => self.apply_create_sequence(create),
            Mutation::AlterSequence(alter) => self.apply_alter_sequence(alter),
            Mutation::DropSequence(drop) => self.apply_drop_sequence(drop),
            Mutation::Rename(rename) => self.apply_rename_relation(rename),
            Mutation::DropView(drop) => self.apply_drop_view(drop),
            Mutation::DropMaterializedView(drop) => self.apply_drop_materialized_view(drop),
            Mutation::AlterIndex(alter) => self.apply_alter_index(alter),
            Mutation::AlterIndexAllInTablespace(all_in) => {
                self.apply_alter_index_all_in_tablespace(all_in)
            }
            Mutation::DropIndex(drop) => self.apply_drop_index(drop),
            Mutation::LockTable(lock) => self.apply_lock_table(lock),
            Mutation::Truncate(truncate) => self.apply_truncate(truncate),
            Mutation::ChangeRelationOwner { id, new_owner } => {
                self.apply_change_relation_owner(id, new_owner)
            }
            Mutation::SetReloptions {
                id,
                kind,
                attributes,
            } => self.apply_set_reloptions(id, *kind, attributes),
            Mutation::SetColumnDefault {
                id,
                column,
                default,
            } => self.apply_set_column_default(id, column, default.as_ref()),
            Mutation::CommentOnRelation { target } => {
                match self.relation_lookup(target, |_| true) {
                    ObjectLookup::Present => MutationResult::Applied,
                    ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                        MutationResult::conflict(format!("relation '{}' does not exist", target))
                    }
                    ObjectLookup::WrongKind | ObjectLookup::Unknown => MutationResult::Applied,
                }
            }
            Mutation::CommentOnColumn { target, column } => {
                match self.relation_lookup(target, |_| true) {
                    ObjectLookup::Present => {
                        if let Some(RelationOverlay::Present(rel)) =
                            self.local.relations.get(target)
                            && rel.columns_complete
                            && !rel.columns.is_empty()
                            && !rel.has_column(column)
                        {
                            return MutationResult::conflict(format!(
                                "column \"{}\" of relation \"{}\" does not exist",
                                column, target
                            ));
                        }
                        MutationResult::Applied
                    }
                    ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                        MutationResult::conflict(format!("relation '{}' does not exist", target))
                    }
                    ObjectLookup::WrongKind | ObjectLookup::Unknown => MutationResult::Applied,
                }
            }
            Mutation::CommentOnSchema { schema } => match self.schema_lookup(schema) {
                ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                    MutationResult::conflict(format!("schema \"{}\" does not exist", schema))
                }
                _ => MutationResult::Applied,
            },
            Mutation::CommentOnType { ty } => {
                if self.database_default_tablespace.is_some() && !self.declared_type_resolves(ty) {
                    return MutationResult::conflict(format!("type \"{ty}\" does not exist"));
                }
                MutationResult::Applied
            }
            Mutation::NoStateChange { .. } => MutationResult::Applied,
            Mutation::ResetReloptions {
                id,
                kind,
                attributes,
            } => self.apply_reset_reloptions(id, *kind, attributes),
            Mutation::SearchPath(search_path) => self.apply_search_path(search_path),
            Mutation::TimeoutSetting(timeout) => self.apply_timeout_setting(timeout),
            Mutation::ResetSettings(target) => self.apply_reset_settings(target),
            Mutation::CheckTimeouts { .. } => self.apply_check_timeouts(),
            Mutation::Sleep { .. } => MutationResult::Applied,
            Mutation::SwitchRole {
                role,
                local,
                is_session_auth,
            } => self.apply_switch_role(role, *local, *is_session_auth),
            Mutation::BeginTransaction => self.apply_begin_transaction(),
            Mutation::CommitTransaction => self.apply_commit_transaction(false),
            Mutation::CommitAndChain => self.apply_commit_transaction(true),
            Mutation::RollbackTransaction => self.apply_rollback_transaction(false),
            Mutation::RollbackAndChain => self.apply_rollback_transaction(true),
            Mutation::RollbackToSavepoint(rollback) => self.apply_rollback_to_savepoint(rollback),
            Mutation::Savepoint(savepoint) => self.apply_savepoint(savepoint),
            Mutation::ReleaseSavepoint(release) => self.apply_release_savepoint(release),
            Mutation::Opaque(opaque) => self.apply_opaque(opaque),
            Mutation::CreateFunction(function) => self.apply_create_function(function),
            Mutation::AlterFunction(function) => self.apply_alter_function(function),
            Mutation::DropFunction(function) => self.apply_drop_function(function),
            Mutation::CreateProcedure(procedure) => self.apply_create_procedure(procedure),
            Mutation::AlterProcedure(procedure) => self.apply_alter_procedure(procedure),
            Mutation::DropProcedure(procedure) => self.apply_drop_procedure(procedure),
            Mutation::CreateAggregate(aggregate) => self.apply_create_aggregate(aggregate),
            Mutation::AlterAggregate(aggregate) => self.apply_alter_aggregate(aggregate),
            Mutation::DropAggregate(aggregate) => self.apply_drop_aggregate(aggregate),
            Mutation::AlterRoutine(routine) => self.apply_alter_routine(routine),
            Mutation::DropRoutine(routine) => self.apply_drop_routine(routine),
            Mutation::CreateCast(create_cast) => self.apply_create_cast(create_cast),
            Mutation::DropCast(drop_cast) => self.apply_drop_cast(drop_cast),
            Mutation::CreateStatistics(create_stats) => self.apply_create_statistics(create_stats),
            Mutation::AlterStatistics(alter_stats) => self.apply_alter_statistics(alter_stats),
            Mutation::DropStatistics(drop_stats) => self.apply_drop_statistics(drop_stats),
            Mutation::Analyze(analyze) => self.apply_analyze(analyze),
            Mutation::CreatePublication(publication) => self.apply_create_publication(publication),
            Mutation::AlterPublication(publication) => self.apply_alter_publication(publication),
            Mutation::DropPublication(publication) => self.apply_drop_publication(publication),
            Mutation::CreateSubscription(subscription) => {
                self.apply_create_subscription(subscription)
            }
            Mutation::AlterSubscription(subscription) => {
                self.apply_alter_subscription(subscription)
            }
            Mutation::DropSubscription(subscription) => self.apply_drop_subscription(subscription),
            Mutation::CreateRole(role) => self.apply_create_role(role),
            Mutation::AlterRole(role) => self.apply_alter_role(role),
            Mutation::DropRole(role) => self.apply_drop_role(role),
            Mutation::Grant(grant) => self.apply_grant(grant),
            Mutation::Revoke(revoke) => self.apply_revoke(revoke),
            Mutation::AlterDefaultPrivileges(adp) => self.apply_alter_default_privileges(adp),
            Mutation::ReassignOwned(reassign) => self.apply_reassign_owned(reassign),
            Mutation::DropOwned(drop_owned) => self.apply_drop_owned(drop_owned),
            Mutation::AlterTriggerExtensionDependency(dep) => {
                self.apply_alter_trigger_extension_dependency(dep)
            }
            Mutation::CreateAccessMethod(cam) => self.apply_create_access_method(cam),
            Mutation::DropAccessMethod(dam) => self.apply_drop_access_method(dam),
            Mutation::CreateTablespace(cts) => self.apply_create_tablespace(cts),
            Mutation::AlterTablespace(ats) => self.apply_alter_tablespace(ats),
            Mutation::DropTablespace(dts) => self.apply_drop_tablespace(dts),
            Mutation::Cluster(cluster) => self.apply_cluster(cluster),
            Mutation::CreateEventTrigger(cet) => self.apply_create_event_trigger(cet),
            Mutation::AlterEventTrigger(aet) => self.apply_alter_event_trigger(aet),
            Mutation::DropEventTrigger(det) => self.apply_drop_event_trigger(det),
            Mutation::AlterSystem(asys) => self.apply_alter_system(asys),
            Mutation::CreateDatabase(create_database) => {
                self.apply_create_database(create_database)
            }
            Mutation::AlterDatabase(alter_database) => self.apply_alter_database(alter_database),
            Mutation::DropDatabase(drop_database) => self.apply_drop_database(drop_database),
            Mutation::Vacuum { table_id, is_full } => self.apply_vacuum(table_id, *is_full),
            Mutation::Reindex {
                target,
                concurrently,
            } => self.apply_reindex(target, *concurrently),
            Mutation::Dml(dml) => self.apply_dml(dml),
        }
    }
}
