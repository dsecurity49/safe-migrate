//! Undo-log replay engine on [`AnalysisState`].
//!
//! Applies recorded [`StateChange`] entries in reverse order to roll back failed statements,
//! `ROLLBACK TO SAVEPOINT`, or full `ROLLBACK` transactions.

use super::*;

impl AnalysisState {
    pub(super) fn snapshot_graph(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let len = self.local.graph.edge_count();
        self.local.push_undo(StateChange::GraphLengthMarker { len });
    }

    pub(super) fn snapshot_graph_full(&mut self) {
        if !self.local.records_undo() {
            return;
        }
        let previous = self.local.graph.edges().to_vec();
        self.local
            .push_undo(StateChange::GraphSnapshot { previous });
    }

    pub(super) fn record_graph_delta(
        &mut self,
        delta: crate::_internal::analysis::graph::GraphEdgeDelta,
    ) {
        if !self.local.records_undo() {
            return;
        }
        self.local.push_undo(StateChange::GraphEdgeDelta { delta });
    }

    /// Replays all [`StateChange`] entries recorded in `frame` in reverse order to restore prior state.
    pub(super) fn rollback_frame(&mut self, mut frame: TransactionFrame) {
        self.rollback_undo_log(std::mem::take(&mut frame.undo_log));
    }

    /// Undo a statement, savepoint, or transaction by replaying its log in reverse.
    pub(super) fn rollback_undo_log(&mut self, mut undo_log: Vec<StateChange>) {
        while let Some(change) = undo_log.pop() {
            match change {
                StateChange::SchemaSnapshot { name, previous } => match previous {
                    Some(overlay) => {
                        self.local.schemas.insert(name, overlay);
                    }
                    None => {
                        self.local.schemas.remove(&name);
                    }
                },
                StateChange::NamespaceSnapshot(snapshot) => {
                    self.local.schemas = snapshot.schemas;
                    self.local.relations = snapshot.relations;
                    self.local.types = snapshot.types;
                    self.local.functions = snapshot.functions;
                    self.local.sequences = snapshot.sequences;
                    self.local.collations = snapshot.collations;
                    self.local.opclasses = snapshot.opclasses;
                    self.local.transforms = snapshot.transforms;
                    self.local.operators = snapshot.operators;
                    self.local.opfamilies = snapshot.opfamilies;
                    self.local.conversions = snapshot.conversions;
                    self.local.ts_parsers = snapshot.ts_parsers;
                    self.local.ts_templates = snapshot.ts_templates;
                    self.local.ts_dicts = snapshot.ts_dicts;
                    self.local.ts_configs = snapshot.ts_configs;
                    self.local.view_operator_deps = snapshot.view_operator_deps;
                    self.local.casts = snapshot.casts;
                    self.local.extensions = snapshot.extensions;
                    self.local.publications = snapshot.publications;
                    self.local.publication_rel_columns = snapshot.publication_rel_columns;
                    self.local.triggers = snapshot.triggers;
                    self.local.constraints = snapshot.constraints;
                    self.local.graph.replace_edges(snapshot.graph);
                    self.baseline_relations = snapshot.baseline_relations;
                    self.baseline_indexes = snapshot.baseline_indexes;
                    self.baseline_foreign_keys = snapshot.baseline_foreign_keys;
                    self.baseline_constraints = snapshot.baseline_constraints;
                    self.baseline_fk_dependencies = snapshot.baseline_fk_dependencies;
                    self.baseline_sequences = snapshot.baseline_sequences;
                    self.baseline_functions = snapshot.baseline_functions;
                    self.scoped_external_dependencies = snapshot.scoped_external_dependencies;
                    self.baseline_schemas = snapshot.baseline_schemas;
                    self.local.search_path = snapshot.search_path;
                    self.local.search_path_template = snapshot.search_path_template;
                    self.local.session_search_path_template = snapshot.session_search_path_template;
                }
                StateChange::RelationSnapshot { id, previous } => {
                    if let Some(prev) = *previous {
                        self.local.relations.insert(id, prev);
                    } else {
                        self.local.relations.remove(&id);
                    }
                }
                StateChange::ColumnRename { .. } => {}
                StateChange::RelationRename {
                    old_id,
                    new_id,
                    previous_new,
                } => {
                    if let Some(mut overlay) = self.local.relations.remove(&new_id) {
                        if let RelationOverlay::Present(state) = &mut overlay {
                            state.id = old_id.clone();
                        }
                        self.local.relations.insert(old_id, overlay);
                    }
                    match *previous_new {
                        Some(overlay) => {
                            self.local.relations.insert(new_id, overlay);
                        }
                        None => {
                            self.local.relations.remove(&new_id);
                        }
                    }
                }
                StateChange::TypeSnapshot { id, previous } => {
                    if let Some(prev) = previous {
                        self.local.types.insert(id, prev);
                    } else {
                        self.local.types.remove(&id);
                    }
                }
                StateChange::SequenceSnapshot { id, previous } => {
                    if let Some(prev) = previous {
                        self.local.sequences.insert(id, prev);
                    } else {
                        self.local.sequences.remove(&id);
                    }
                }
                StateChange::SequenceRename {
                    old_id,
                    new_id,
                    previous_new,
                } => {
                    if let Some(mut overlay) = self.local.sequences.remove(&new_id) {
                        if let SequenceOverlay::Present(state) = &mut overlay {
                            state.id = old_id.clone();
                        }
                        self.local.sequences.insert(old_id, overlay);
                    }
                    match *previous_new {
                        Some(overlay) => {
                            self.local.sequences.insert(new_id, overlay);
                        }
                        None => {
                            self.local.sequences.remove(&new_id);
                        }
                    }
                }
                StateChange::ExtensionSnapshot { name, previous } => {
                    if let Some(prev) = previous {
                        self.local.extensions.insert(name, prev);
                    } else {
                        self.local.extensions.remove(&name);
                    }
                }
                StateChange::FunctionSnapshot { id, previous } => {
                    if let Some(prev) = previous {
                        self.local.functions.insert(id, prev);
                    } else {
                        self.local.functions.remove(&id);
                    }
                }
                StateChange::PublicationRelColumnsSnapshot { previous } => {
                    self.local.publication_rel_columns = previous;
                }
                StateChange::PublicationSnapshot { id, previous } => {
                    if let Some(prev) = previous {
                        self.local.publications.insert(id.name, prev);
                    } else {
                        self.local.publications.remove(&id.name);
                    }
                }
                StateChange::SubscriptionSnapshot {
                    id,
                    previous,
                    previous_baseline_name,
                } => {
                    if let Some(prev) = previous {
                        self.local.subscriptions.insert(id.name.clone(), prev);
                    } else {
                        self.local.subscriptions.remove(&id.name);
                    }
                    if let Some(base) = previous_baseline_name {
                        self.local.subscription_baseline_names.insert(id.name, base);
                    } else {
                        self.local.subscription_baseline_names.remove(&id.name);
                    }
                }
                StateChange::RoleSnapshot { id, previous } => {
                    if let Some(prev) = previous {
                        self.local.roles.insert(id, prev);
                    } else {
                        self.local.roles.remove(&id);
                    }
                }
                StateChange::RoleMembershipGrantorsSnapshot {
                    previous,
                    previous_complete,
                } => {
                    self.local.role_membership_grantors = previous;
                    self.local.role_membership_grantors_complete = previous_complete;
                }
                StateChange::TriggerSnapshot { id, previous } => {
                    if let Some(prev) = previous {
                        self.local.triggers.insert(id, prev);
                    } else {
                        self.local.triggers.remove(&id);
                    }
                }
                StateChange::ConstraintSnapshot {
                    table_id,
                    name,
                    previous,
                } => {
                    let key = (table_id, name);
                    if let Some(previous) = previous {
                        self.local.constraints.insert(key, previous);
                    } else {
                        self.local.constraints.remove(&key);
                    }
                }
                StateChange::BaselineForeignKeysSnapshot { previous } => {
                    self.baseline_foreign_keys = previous;
                }
                StateChange::BaselineConstraintsSnapshot { previous } => {
                    self.baseline_constraints = previous;
                }
                StateChange::BaselineSetRenameSnapshot {
                    set,
                    old,
                    new,
                    old_present,
                    new_present,
                } => {
                    let target = match set {
                        BaselineSet::Relations => &mut self.baseline_relations,
                        BaselineSet::Indexes => &mut self.baseline_indexes,
                        BaselineSet::FkDependencies => &mut self.baseline_fk_dependencies,
                        BaselineSet::Sequences => &mut self.baseline_sequences,
                        BaselineSet::Functions => &mut self.baseline_functions,
                    };
                    if new_present {
                        target.insert(new);
                    } else {
                        target.remove(&new);
                    }
                    if old_present {
                        target.insert(old);
                    }
                }
                StateChange::GraphLengthMarker { len } => {
                    self.local.graph.truncate(len);
                }
                StateChange::GraphSnapshot { previous } => {
                    self.local.graph.replace_edges(previous);
                }
                StateChange::GraphEdgeDelta { delta } => {
                    self.local.graph.restore_edge_delta(delta);
                }
                StateChange::RoleContextSnapshot {
                    current_role,
                    current_role_known,
                    persistent_current_role,
                    persistent_current_role_known,
                    session_role,
                    session_role_known,
                    persistent_session_role,
                    persistent_session_role_known,
                    authenticated_role,
                    authenticated_role_known,
                } => {
                    self.local.current_role = current_role;
                    self.local.current_role_known = current_role_known;
                    self.local.persistent_current_role = persistent_current_role;
                    self.local.persistent_current_role_known = persistent_current_role_known;
                    self.local.session_role = session_role;
                    self.local.session_role_known = session_role_known;
                    self.local.persistent_session_role = persistent_session_role;
                    self.local.persistent_session_role_known = persistent_session_role_known;
                    self.local.authenticated_role = authenticated_role;
                    self.local.authenticated_role_known = authenticated_role_known;
                }
                StateChange::SearchPathSnapshot {
                    previous,
                    previous_template,
                    previous_session_template,
                } => {
                    self.local.search_path = previous;
                    self.local.search_path_template = previous_template;
                    self.local.session_search_path_template = previous_session_template;
                }
                StateChange::TempNamespaceSnapshot {
                    previous,
                    previous_search_path,
                } => {
                    self.local.temp_namespace_created = previous;
                    self.local.search_path = previous_search_path;
                }
                StateChange::TimeoutSettingsSnapshot {
                    lock_timeout,
                    statement_timeout,
                    idle_in_transaction_session_timeout,
                    transaction_timeout,
                    check_function_bodies,
                    timezone_is_utc,
                } => {
                    self.local.lock_timeout = lock_timeout;
                    self.local.statement_timeout = statement_timeout;
                    self.local.idle_in_transaction_session_timeout =
                        idle_in_transaction_session_timeout;
                    self.local.transaction_timeout = transaction_timeout;
                    self.local.check_function_bodies = check_function_bodies;
                    self.local.timezone_is_utc = timezone_is_utc;
                }
                StateChange::GenerationCounterSnapshot { previous } => {
                    self.local.generation_counter = previous;
                }
                StateChange::CreatedTablespacesSnapshot { previous } => {
                    self.local.created_tablespaces = previous;
                }
                StateChange::AccessMethodsSnapshot {
                    previous,
                    authoritative,
                } => {
                    self.local.access_methods = previous;
                    self.local.access_methods_authoritative = authoritative;
                }
                StateChange::TablespacesSnapshot {
                    previous,
                    default_tablespace,
                } => {
                    self.local.tablespaces = previous;
                    self.database_default_tablespace = default_tablespace;
                }
                StateChange::EventTriggersSnapshot { previous } => {
                    self.local.event_triggers = previous;
                }
                StateChange::ForeignDataWrappersSnapshot { previous } => {
                    self.local.foreign_data_wrappers = previous;
                }
                StateChange::ForeignServersSnapshot { previous } => {
                    self.local.foreign_servers = previous;
                }
                StateChange::UserMappingsSnapshot { previous } => {
                    self.local.user_mappings = previous;
                }
                StateChange::LanguagesSnapshot { previous } => {
                    self.local.languages = previous;
                }
                StateChange::TransformsSnapshot { previous } => {
                    self.local.transforms = previous;
                }
                StateChange::OperatorsSnapshot { previous } => {
                    self.local.operators = previous;
                }
                StateChange::OpfamiliesSnapshot { previous } => {
                    self.local.opfamilies = previous;
                }
                StateChange::OpclassesSnapshot { previous } => {
                    self.local.opclasses = previous;
                }
                StateChange::CollationsSnapshot { previous } => {
                    self.local.collations = previous;
                }
                StateChange::ConversionsSnapshot { previous } => {
                    self.local.conversions = previous;
                }
                StateChange::TsParsersSnapshot { previous } => {
                    self.local.ts_parsers = previous;
                }
                StateChange::TsTemplatesSnapshot { previous } => {
                    self.local.ts_templates = previous;
                }
                StateChange::TsDictsSnapshot { previous } => {
                    self.local.ts_dicts = previous;
                }
                StateChange::TsConfigsSnapshot { previous } => {
                    self.local.ts_configs = previous;
                }
                StateChange::ViewOperatorDepsSnapshot { previous } => {
                    self.local.view_operator_deps = previous;
                }
                StateChange::DefaultAclsSnapshot { previous } => {
                    self.local.default_acls = previous;
                }
                StateChange::NonTablePrivilegesSnapshot {
                    schemas,
                    functions,
                    types,
                    sequences,
                } => {
                    self.local.schema_privileges = schemas;
                    self.local.function_privileges = functions;
                    self.local.type_privileges = types;
                    self.local.sequence_privileges = sequences;
                }
                StateChange::TxAddedEnumValuesSnapshot { previous } => {
                    self.local.tx_added_enum_values = previous;
                }
                StateChange::TxReadOnlySnapshot { previous } => {
                    self.local.tx_read_only = previous;
                }
                StateChange::ConfidenceSnapshot { previous } => {
                    self.local.confidence = previous;
                }
                StateChange::EvidenceLengthMarker { len } => {
                    let preserved: Vec<_> = self
                        .local
                        .evidence
                        .records()
                        .iter()
                        .skip(len)
                        .filter(|entry| {
                            entry.code
                                == crate::_internal::analysis::evidence::EvidenceCode::TransactionAborted
                        })
                        .cloned()
                        .collect();
                    self.local.evidence.truncate(len);
                    for entry in preserved {
                        self.local.evidence.insert(entry);
                    }
                }
                StateChange::NotEvaluatedLength { len } => {
                    // A rollback cannot make an earlier aborted transaction
                    // evaluatable again, so keep those entries and taint below.
                    let preserved: Vec<_> = self
                        .not_evaluated
                        .iter()
                        .skip(len)
                        .filter(|entry| {
                            entry.cause
                                == crate::_internal::analysis::evidence::EvidenceCode::TransactionAborted
                        })
                        .cloned()
                        .collect();
                    self.not_evaluated.truncate(len);
                    self.not_evaluated.extend(preserved);
                }
                StateChange::CoDroppedObjectsSnapshot { previous } => {
                    self.co_dropped_objects = previous;
                }
                StateChange::CastsSnapshot { previous } => {
                    self.local.casts = previous;
                }
                StateChange::TransactionTableActivity { .. }
                | StateChange::TransactionRlsEnabled { .. }
                | StateChange::TransactionPermissivePolicy { .. } => {}
                StateChange::ScriptActivityTruncate {
                    locked_len,
                    dml_len,
                } => {
                    self.local.script_locked_tables.truncate(locked_len);
                    self.local.script_dml_targets.truncate(dml_len);
                }
                StateChange::TableRewriteStatement { id } => {
                    self.local.table_rewrite_statements.remove(&id);
                }
            }
        }
        if self.not_evaluated.iter().any(|entry| {
            entry.cause == crate::_internal::analysis::evidence::EvidenceCode::TransactionAborted
        }) || self.local.evidence.records().iter().any(|entry| {
            entry.code == crate::_internal::analysis::evidence::EvidenceCode::TransactionAborted
        }) {
            self.local.confidence = Confidence::Tainted;
        }
        debug_assert!(self.local.graph.indexes_are_valid());
    }

    /// Starts a temporary per-statement undo frame so a failed statement can roll back its partial changes cleanly.
    pub(crate) fn begin_statement_undo(&mut self) {
        debug_assert!(self.local.statement_undo_log.is_none());
        self.local.statement_undo_log = Some(Vec::new());
        self.local.statement_snapshot_ids.clear();
    }

    /// Merges the per-statement undo frame into the enclosing transaction frame (or discards it in autocommit mode).
    pub(crate) fn commit_statement_undo(&mut self) {
        self.local.statement_undo_log = None;
        self.local.statement_snapshot_ids.clear();
    }

    pub(crate) fn transaction_shape(&self) -> Vec<(TransactionFrameKind, usize)> {
        self.local
            .transactions
            .iter()
            .map(|frame| (frame.kind.clone(), frame.undo_log.len()))
            .collect()
    }

    /// Rolls back and pops the active per-statement undo frame after a statement conflict.
    pub(crate) fn rollback_statement_undo(&mut self) -> Result<(), &'static str> {
        let Some(undo_log) = self.local.statement_undo_log.take() else {
            return Err("statement undo journal was already closed");
        };
        self.rollback_undo_log(undo_log);
        self.local.statement_snapshot_ids.clear();
        Ok(())
    }

    pub(crate) fn transaction_undo_checkpoint(&self) -> Option<(usize, usize)> {
        self.local
            .transactions
            .last()
            .map(|frame| (self.local.transactions.len(), frame.undo_log.len()))
    }

    pub(crate) fn rollback_to_transaction_undo_checkpoint(
        &mut self,
        transaction_depth: usize,
        undo_len: usize,
    ) -> Result<(), &'static str> {
        if self.local.transactions.len() != transaction_depth {
            return Err("statement changed transaction depth while using an undo checkpoint");
        }
        let Some(frame) = self.local.transactions.last_mut() else {
            return Err("statement undo checkpoint lost its transaction frame");
        };
        if frame.undo_log.len() < undo_len {
            return Err("statement shortened the transaction undo log unexpectedly");
        }
        let statement_undo = frame.undo_log.split_off(undo_len);
        self.rollback_undo_log(statement_undo);
        self.local.statement_snapshot_ids.clear();
        debug_assert!(self.local.graph.indexes_are_valid());
        Ok(())
    }
}
