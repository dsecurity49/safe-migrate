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
    pub(crate) fn alter_table_strong_lock_mode(
        action: &AlterTableActionMutation,
    ) -> Option<crate::_internal::analysis::facts::LockModeFact> {
        use crate::_internal::analysis::facts::LockModeFact;
        match action {
            AlterTableActionMutation::SetTableOptions { attributes }
            | AlterTableActionMutation::ResetTableOptions { attributes }
                if !attributes.iter().any(|a| {
                    a.namespace.is_none() && a.name.eq_ignore_ascii_case("user_catalog_table")
                }) =>
            {
                None
            }
            AlterTableActionMutation::ValidateConstraint { .. }
            | AlterTableActionMutation::AttachPartition { .. }
            | AlterTableActionMutation::SetStatistics { .. }
            | AlterTableActionMutation::SetColumnOptions { .. }
            | AlterTableActionMutation::ResetColumnOptions { .. }
            | AlterTableActionMutation::SetCluster { .. }
            | AlterTableActionMutation::DetachPartition {
                mode:
                    crate::_internal::analysis::facts::DetachPartitionMode::Concurrently
                    | crate::_internal::analysis::facts::DetachPartitionMode::Finalize,
                ..
            } => None,
            AlterTableActionMutation::AddForeignKey { .. }
            | AlterTableActionMutation::EnableTrigger { .. }
            | AlterTableActionMutation::DisableTrigger { .. }
            | AlterTableActionMutation::SetTriggerMode { .. }
            | AlterTableActionMutation::SetRuleMode { .. } => Some(LockModeFact::ShareRowExclusive),
            _ => Some(LockModeFact::AccessExclusive),
        }
    }

    pub(crate) fn alter_table_action_takes_strong_lock(action: &AlterTableActionMutation) -> bool {
        Self::alter_table_strong_lock_mode(action).is_some()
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

        if self.local.tx_read_only && Self::is_read_only_forbidden_mutation(mutation) {
            if self.in_transaction() {
                self.local.transaction_aborted = true;
            }
            return MutationResult::conflict(
                "cannot execute write statement in a read-only transaction".to_string(),
            );
        }

        let drop_index_tables: Vec<ObjectId> = match mutation {
            Mutation::DropIndex(di) if !di.concurrently => di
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
        let pre_drop_temp_or_new: std::collections::HashSet<
            crate::_internal::ast::identifiers::ObjectId,
        > = match mutation {
            Mutation::DropTable(dt) => dt
                .ids
                .iter()
                .filter(|id| {
                    id.schema == "pg_temp"
                        || matches!(
                            self.local.relations.get(*id),
                            Some(crate::_internal::model::relation::RelationOverlay::Present(r))
                                if r.persistence == crate::_internal::model::relation::Persistence::Temporary
                                    || r.generation > 0
                        )
                })
                .cloned()
                .collect(),
            _ => std::collections::HashSet::new(),
        };
        let result = self.apply_inner(mutation, precomputed_cascade);
        if matches!(result, MutationResult::Conflict(_)) && !self.local.transactions.is_empty() {
            self.local.transaction_aborted = true;
        } else if matches!(
            result,
            MutationResult::Applied | MutationResult::Unresolved(_)
        ) {
            if self.in_transaction() {
                match mutation {
                    Mutation::AlterTable(alter) => match &alter.action {
                        crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity {
                            enabled: true,
                        } => {
                            self.local.push_undo(
                                crate::_internal::analysis::transaction::StateChange::TransactionRlsEnabled {
                                    id: alter.id.clone(),
                                    forced: false,
                                },
                            );
                        }
                        crate::_internal::analysis::mutations::AlterTableActionMutation::SetForceRowSecurity {
                            enabled: true,
                        } => {
                            self.local.push_undo(
                                crate::_internal::analysis::transaction::StateChange::TransactionRlsEnabled {
                                    id: alter.id.clone(),
                                    forced: true,
                                },
                            );
                        }
                        _ => {}
                    },
                    Mutation::CreatePolicy(policy) if policy.permissive => {
                        self.local.push_undo(
                            crate::_internal::analysis::transaction::StateChange::TransactionPermissivePolicy {
                                table: policy.table.clone(),
                            },
                        );
                    }
                    _ => {}
                }
            }
            use crate::_internal::analysis::facts::LockModeFact;
            let mut recorded_locks: Vec<(
                crate::_internal::ast::identifiers::ObjectId,
                LockModeFact,
            )> = Vec::new();
            let mut record_lock = |id: crate::_internal::ast::identifiers::ObjectId,
                                   mode: LockModeFact| {
                recorded_locks.push((id, mode));
            };
            match mutation {
                Mutation::AlterTable(alter) => {
                    if let Some(mode) = Self::alter_table_strong_lock_mode(&alter.action) {
                        record_lock(alter.id.clone(), mode);
                    }
                }
                Mutation::DropTable(dt) => {
                    for id in &dt.ids {
                        record_lock(id.clone(), LockModeFact::AccessExclusive);
                    }
                }
                Mutation::Reindex {
                    target:
                        Some(crate::_internal::analysis::mutations::ReindexTargetMutation::Table(id)),
                    concurrently: false,
                } => {
                    record_lock(id.clone(), LockModeFact::Share);
                }
                Mutation::RefreshMaterializedView(rmv) if !rmv.concurrently => {
                    record_lock(rmv.id.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::CreateIndex(ci) if !ci.concurrently => {
                    record_lock(ci.table.clone(), LockModeFact::Share);
                }
                Mutation::DropIndex(di) if !di.concurrently => {
                    for table_id in drop_index_tables {
                        record_lock(table_id, LockModeFact::AccessExclusive);
                    }
                }
                Mutation::CreateTrigger(t) => {
                    record_lock(t.table.clone(), LockModeFact::ShareRowExclusive);
                }
                Mutation::DropTrigger(t) => {
                    record_lock(t.table.clone(), LockModeFact::ShareRowExclusive);
                }
                Mutation::RenameTrigger(t) => {
                    record_lock(t.table.clone(), LockModeFact::ShareRowExclusive);
                }
                Mutation::CreatePolicy(p) => {
                    record_lock(p.table.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::AlterPolicy(p) => {
                    record_lock(p.table.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::DropPolicy(p) => {
                    record_lock(p.table.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::CreateRule(r) => {
                    record_lock(r.table.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::AlterRule(r) => {
                    record_lock(r.table.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::DropRule(r) => {
                    record_lock(r.table.clone(), LockModeFact::AccessExclusive);
                }
                Mutation::Truncate(tr) => {
                    for target in &tr.targets {
                        record_lock(target.id.clone(), LockModeFact::AccessExclusive);
                    }
                }
                Mutation::LockTable(lt) if lt.mode.blocks_writes() => {
                    for target in &lt.targets {
                        record_lock(target.id.clone(), lt.mode);
                        if !target.only {
                            let descs: Vec<_> = self
                                .inherited_descendants(&target.id)
                                .into_iter()
                                .chain(self.local.graph.partition_descendants(&target.id))
                                .collect();
                            for desc in descs {
                                record_lock(desc, lt.mode);
                            }
                        }
                    }
                }
                Mutation::Cluster(crate::_internal::analysis::mutations::ClusterMutation {
                    table: Some(id),
                    ..
                }) => {
                    record_lock(id.clone(), LockModeFact::AccessExclusive);
                    let descs = self.local.graph.partition_descendants(id);
                    for desc in descs {
                        record_lock(desc, LockModeFact::AccessExclusive);
                    }
                }
                Mutation::Rename(rename) => {
                    record_lock(rename.old_id.clone(), LockModeFact::AccessExclusive);
                    record_lock(rename.new_id.clone(), LockModeFact::AccessExclusive);
                }
                _ => {}
            }
            for (id, mode) in recorded_locks {
                let is_temp_or_new = pre_drop_temp_or_new.contains(&id)
                    || id.schema == "pg_temp"
                    || matches!(
                        self.local.relations.get(&id),
                        Some(crate::_internal::model::relation::RelationOverlay::Present(r))
                            if r.persistence == crate::_internal::model::relation::Persistence::Temporary
                                || r.generation > 0
                    );
                if self.in_transaction() {
                    self.local.push_undo(StateChange::TransactionTableActivity {
                        id,
                        is_dml: false,
                        lock_mode: Some(mode),
                        is_temp_or_new,
                    });
                } else if !is_temp_or_new && !self.local.script_locked_tables.contains(&id) {
                    let locked_len = self.local.script_locked_tables.len();
                    let dml_len = self.local.script_dml_targets.len();
                    if self.local.statement_undo_log.is_some() {
                        self.local.push_undo(StateChange::ScriptActivityTruncate {
                            locked_len,
                            dml_len,
                        });
                    }
                    self.local.script_locked_tables.push(id);
                }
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
                if self.baseline_is_available()
                    && self.baseline_has_coverage(crate::_internal::db::cache::CatalogFamily::Types)
                    && !self.declared_type_resolves(ty)
                {
                    return MutationResult::conflict(format!("type \"{ty}\" does not exist"));
                }
                MutationResult::Applied
            }
            Mutation::CommentOnConstraint {
                table,
                domain,
                constraint,
            } => {
                if let Some(table_id) = table {
                    match self.relation_lookup(table_id, |_| true) {
                        ObjectLookup::Present => {
                            if !self
                                .local
                                .constraints
                                .contains_key(&(table_id.clone(), constraint.clone()))
                                && (self.baseline_is_available()
                                    || matches!(
                                        self.local.relations.get(table_id),
                                        Some(RelationOverlay::Present(rel)) if rel.generation > 0
                                    ))
                            {
                                return MutationResult::conflict(format!(
                                    "constraint \"{constraint}\" for table \"{table_id}\" does not exist"
                                ));
                            }
                            MutationResult::Applied
                        }
                        ObjectLookup::AuthoritativelyAbsent | ObjectLookup::Tombstone => {
                            MutationResult::conflict(format!(
                                "relation '{table_id}' does not exist"
                            ))
                        }
                        ObjectLookup::WrongKind | ObjectLookup::Unknown => MutationResult::Applied,
                    }
                } else if let Some(domain_ty) = domain {
                    if self.baseline_has_coverage(crate::_internal::db::cache::CatalogFamily::Types)
                        && !self.declared_type_resolves(domain_ty)
                    {
                        return MutationResult::conflict(format!(
                            "type \"{domain_ty}\" does not exist"
                        ));
                    }
                    MutationResult::Applied
                } else {
                    MutationResult::Applied
                }
            }
            Mutation::CommentOnFunction {
                name,
                explicit_schema,
                arg_types,
            } => {
                let is_builtin = (!*explicit_schema || name.schema == "pg_catalog")
                    && crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine_for_version(
                        &name.name,
                        self.pg_version().num(),
                    );
                if is_builtin {
                    return MutationResult::Applied;
                }
                let candidate_schemas: Vec<String> = if *explicit_schema {
                    vec![name.schema.clone()]
                } else {
                    let mut schemas = Vec::new();
                    for entry in self.routine_search_path() {
                        if let Some(sch) = entry.searched_schema()
                            && sch != "pg_catalog"
                            && !schemas.iter().any(|s| s == sch)
                        {
                            schemas.push(sch.to_string());
                        }
                    }
                    if schemas.is_empty() {
                        schemas.push(name.schema.clone());
                    }
                    schemas
                };
                let found = if let Some(args) = arg_types {
                    let norm: Vec<String> = args
                        .iter()
                        .map(|a| {
                            crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                                a,
                                self.builtin_types(),
                            )
                            .render()
                        })
                        .collect();
                    let sig_name = format!("{}({})", name.name, norm.join(","));
                    candidate_schemas.iter().any(|sch| {
                        let sig = ObjectId::new(sch.clone(), sig_name.clone());
                        matches!(
                            self.local.functions.get(&sig),
                            Some(crate::_internal::model::function::FunctionOverlay::Present(
                                _
                            ))
                        )
                    })
                } else {
                    candidate_schemas.iter().any(|sch| {
                        let target = ObjectId::new(sch.clone(), name.name.clone());
                        self.routine_overloads_under(&target).next().is_some()
                    })
                };
                let provable = if *explicit_schema {
                    self.routine_catalog_authoritative_for_schema(&name.schema)
                } else {
                    let path = self.routine_search_path();
                    !path.is_empty()
                        && path.iter().all(|entry| match entry.searched_schema() {
                            Some("pg_catalog") => true,
                            Some(sch) => self.routine_catalog_authoritative_for_schema(sch),
                            None => false,
                        })
                };
                if !found && provable {
                    return MutationResult::conflict(format!("function {name} does not exist"));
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
            Mutation::SetTransactionMode { read_only } => {
                if let Some(ro) = read_only {
                    let previous = self.local.tx_read_only;
                    self.local.push_undo(
                        crate::_internal::analysis::transaction::StateChange::TxReadOnlySnapshot {
                            previous,
                        },
                    );
                    self.local.tx_read_only = *ro;
                }
                MutationResult::Applied
            }
            Mutation::Discard { all } => {
                if *all && self.in_transaction() {
                    self.local.transaction_aborted = true;
                    return MutationResult::conflict(
                        "DISCARD ALL cannot run inside a transaction block".to_string(),
                    );
                }
                self.taint(
                    crate::_internal::analysis::evidence::EvidenceCode::UnmodeledState,
                    crate::_internal::analysis::evidence::EvidenceScope::Chain,
                );
                MutationResult::Applied
            }
            Mutation::CheckTxEnumCasts(casts) => {
                if !self.local.tx_added_enum_values.is_empty() {
                    for (literal, target_type) in casts {
                        if let Some(conflict) =
                            self.check_tx_added_enum_literal(None, Some(target_type), literal)
                        {
                            if self.in_transaction() {
                                self.local.transaction_aborted = true;
                            }
                            return conflict;
                        }
                    }
                }
                MutationResult::Applied
            }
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
            Mutation::AlterMaterializedViewExtensionDependency {
                id,
                extension,
                is_no: _,
            } => {
                if let Err(result) = self.ensure_relation_target(
                    id,
                    |kind| {
                        *kind == crate::_internal::model::relation::RelationKind::MaterializedView
                    },
                    format!("relation \"{id}\" does not exist"),
                    format!("\"{id}\" is not a materialized view"),
                ) {
                    return result;
                }
                match self.local.extensions.get(extension) {
                    Some(crate::_internal::model::extension::ExtensionOverlay::Present(_)) => {
                        MutationResult::Applied
                    }
                    Some(crate::_internal::model::extension::ExtensionOverlay::Dropped) => {
                        MutationResult::conflict(format!(
                            "extension \"{extension}\" does not exist"
                        ))
                    }
                    None if self.baseline_is_available()
                        && self.baseline_has_coverage(
                            crate::_internal::db::cache::CatalogFamily::Extensions,
                        ) =>
                    {
                        MutationResult::conflict(format!(
                            "extension \"{extension}\" does not exist"
                        ))
                    }
                    None => {
                        self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                        MutationResult::Applied
                    }
                }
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
            Mutation::Copy(copy) => self.apply_copy(copy),
            Mutation::Call(call) => self.apply_call(call),
            Mutation::Explain(explain) => self.apply_explain(explain),
            Mutation::Prepare(prepare) => self.apply_prepare(prepare),
            Mutation::Deallocate(deallocate) => self.apply_deallocate(deallocate),
            Mutation::CreateLanguage(f) => self.apply_create_language(f),
            Mutation::AlterLanguage(f) => self.apply_alter_language(f),
            Mutation::DropLanguage(f) => self.apply_drop_language(f),
            Mutation::CreateTransform(f) => self.apply_create_transform(f),
            Mutation::DropTransform(f) => self.apply_drop_transform(f),
            Mutation::CreateOperator(f) => self.apply_create_operator(f),
            Mutation::AlterOperator(f) => self.apply_alter_operator(f),
            Mutation::DropOperator(f) => self.apply_drop_operator(f),
            Mutation::CreateOperatorFamily(f) => self.apply_create_operator_family(f),
            Mutation::AlterOperatorFamily(f) => self.apply_alter_operator_family(f),
            Mutation::DropOperatorFamily(f) => self.apply_drop_operator_family(f),
            Mutation::CreateOperatorClass(f) => self.apply_create_operator_class(f),
            Mutation::AlterOperatorClass(f) => self.apply_alter_operator_class(f),
            Mutation::DropOperatorClass(f) => self.apply_drop_operator_class(f),
            Mutation::CreateCollation(f) => self.apply_create_collation(f),
            Mutation::AlterCollation(f) => self.apply_alter_collation(f),
            Mutation::DropCollation(f) => self.apply_drop_collation(f),
            Mutation::CreateConversion(f) => self.apply_create_conversion(f),
            Mutation::AlterConversion(f) => self.apply_alter_conversion(f),
            Mutation::DropConversion(f) => self.apply_drop_conversion(f),
            Mutation::CreateTextSearch(f) => self.apply_create_text_search(f),
            Mutation::AlterTextSearch(f) => self.apply_alter_text_search(f),
            Mutation::DropTextSearch(f) => self.apply_drop_text_search(f),
            Mutation::CreateForeignDataWrapper(f) => self.apply_create_foreign_data_wrapper(f),
            Mutation::AlterForeignDataWrapper(f) => self.apply_alter_foreign_data_wrapper(f),
            Mutation::DropForeignDataWrapper(f) => self.apply_drop_foreign_data_wrapper(f),
            Mutation::CreateServer(f) => self.apply_create_server(f),
            Mutation::AlterServer(f) => self.apply_alter_server(f),
            Mutation::DropServer(f) => self.apply_drop_server(f),
            Mutation::CreateUserMapping(f) => self.apply_create_user_mapping(f),
            Mutation::AlterUserMapping(f) => self.apply_alter_user_mapping(f),
            Mutation::DropUserMapping(f) => self.apply_drop_user_mapping(f),
            Mutation::CreateForeignTable { table, server_name } => {
                self.apply_create_foreign_table(table, server_name)
            }
            Mutation::AlterForeignTable {
                target,
                if_exists,
                has_unsupported_action,
            } => self.apply_alter_foreign_table(target, *if_exists, *has_unsupported_action),
            Mutation::DropForeignTable {
                targets,
                if_exists,
                cascade,
            } => self.apply_drop_foreign_table(targets, *if_exists, *cascade),
            Mutation::ImportForeignSchema(f) => self.apply_import_foreign_schema(f),
            Mutation::CreateDatabase(create_database) => {
                self.apply_create_database(create_database)
            }
            Mutation::AlterDatabase(alter_database) => self.apply_alter_database(alter_database),
            Mutation::DropDatabase(drop_database) => self.apply_drop_database(drop_database),
            Mutation::Vacuum {
                table_id,
                is_full,
                only_database_stats,
                invalid_option,
            } => self.apply_vacuum(
                table_id,
                *is_full,
                *only_database_stats,
                invalid_option.as_deref(),
            ),
            Mutation::Repack {
                table_id,
                concurrently,
                using_index,
                invalid_option,
            } => self.apply_repack(
                table_id.as_ref(),
                *concurrently,
                using_index.as_ref(),
                invalid_option.as_deref(),
            ),
            Mutation::Wait => self.apply_wait(),
            Mutation::ValidateGuc { name, value } => {
                self.apply_validate_guc(name, value.as_deref())
            }
            Mutation::Reindex {
                target,
                concurrently,
            } => self.apply_reindex(target, *concurrently),
            Mutation::Dml(dml) => self.apply_dml(dml),
        }
    }

    /// Returns `true` when `mutation` modifies persistent database state and is
    /// rejected by PostgreSQL (`25006 read_only_sql_transaction`) in a `READ ONLY`
    /// transaction.
    fn is_read_only_forbidden_mutation(mutation: &Mutation) -> bool {
        match mutation {
            Mutation::BeginTransaction
            | Mutation::CommitTransaction
            | Mutation::CommitAndChain
            | Mutation::RollbackTransaction
            | Mutation::RollbackAndChain
            | Mutation::RollbackToSavepoint(_)
            | Mutation::Savepoint(_)
            | Mutation::ReleaseSavepoint(_)
            | Mutation::SetTransactionMode { .. }
            | Mutation::SearchPath(_)
            | Mutation::TimeoutSetting(_)
            | Mutation::ResetSettings(_)
            | Mutation::CheckTimeouts { .. }
            | Mutation::Sleep { .. }
            | Mutation::SwitchRole { .. }
            | Mutation::Discard { .. }
            | Mutation::CheckTxEnumCasts(_)
            | Mutation::NoStateChange { .. }
            | Mutation::Opaque(_)
            | Mutation::Analyze(_)
            | Mutation::Vacuum { .. }
            | Mutation::Repack { .. }
            | Mutation::Wait
            | Mutation::ValidateGuc { .. }
            | Mutation::Explain(_)
            | Mutation::Prepare(_)
            | Mutation::Deallocate(_) => false,
            Mutation::CreateTable(ct) => {
                ct.persistence
                    != crate::_internal::analysis::mutations::PersistenceMutation::Temporary
            }
            Mutation::Dml(dml) => dml.target_id.schema != "pg_temp",
            _ => true,
        }
    }
}
