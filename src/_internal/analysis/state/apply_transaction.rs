//! Transaction and savepoint lifecycle transitions (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `RELEASE SAVEPOINT`).
//!
//! Manages the transaction frame stack, `AND CHAIN` continuation, transaction-local `SET LOCAL`
//! resets, and `ON COMMIT DELETE ROWS` / `ON COMMIT DROP` temporary table actions.

use super::{AnalysisState, MutationResult};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::mutations::{
    DropTable, ReleaseSavepointMutation, RollbackToSavepointMutation, SavepointMutation,
};
use crate::_internal::analysis::transaction::TransactionFrame;
use crate::_internal::model::relation::{OnCommitAction, Persistence, RelationOverlay};

impl AnalysisState {
    /// Clears file-scoped `SET TRANSACTION READ ONLY` when no explicit transaction is open.
    pub(crate) fn reset_implicit_tx_read_only(&mut self) {
        if !self.in_transaction() {
            self.local.tx_read_only = false;
        }
    }

    pub(super) fn apply_begin_transaction(&mut self) -> MutationResult {
        if self.local.transactions.is_empty() {
            self.local.transactions.push(TransactionFrame::root());
            MutationResult::Applied
        } else {
            MutationResult::NoOp
        }
    }

    pub(super) fn apply_commit_transaction(&mut self, chain: bool) -> MutationResult {
        self.local.script_locked_tables.clear();
        self.local.script_dml_targets.clear();
        self.local.committed_rls_checks.clear();
        self.local.committed_rls_permissive_tables.clear();
        if chain && self.local.transactions.is_empty() {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            return MutationResult::conflict(
                "COMMIT AND CHAIN can only be used in transaction blocks".to_string(),
            );
        }

        // PostgreSQL COMMIT AND CHAIN starts the chained transaction with the
        // same read-only characteristic as the committing transaction.
        let chained_read_only = chain && self.local.tx_read_only;
        if self.local.transaction_aborted {
            while let Some(frame) = self.local.transactions.pop() {
                self.rollback_frame(frame);
            }
        } else {
            let mut renamed_to_current: std::collections::HashMap<
                crate::_internal::ast::identifiers::ObjectId,
                crate::_internal::ast::identifiers::ObjectId,
            > = std::collections::HashMap::new();
            let mut rls_entries: Vec<(crate::_internal::ast::identifiers::ObjectId, bool)> =
                Vec::new();
            let mut permissive_tables: std::collections::HashSet<
                crate::_internal::ast::identifiers::ObjectId,
            > = std::collections::HashSet::new();
            // Walk frames in reverse so later renames map earlier RLS-enable
            // entries to each table's final post-commit ObjectId.
            for frame in self.local.transactions.iter().rev() {
                for change in frame.undo_log.iter().rev() {
                    match change {
                        crate::_internal::analysis::transaction::StateChange::RelationRename {
                            old_id,
                            new_id,
                            ..
                        } => {
                            let resolved = renamed_to_current
                                .get(new_id)
                                .cloned()
                                .unwrap_or_else(|| new_id.clone());
                            renamed_to_current.insert(old_id.clone(), resolved);
                        }
                        crate::_internal::analysis::transaction::StateChange::TransactionRlsEnabled {
                            id,
                            forced,
                        } => {
                            let current_id = renamed_to_current
                                .get(id)
                                .cloned()
                                .unwrap_or_else(|| id.clone());
                            rls_entries.push((current_id, *forced));
                        }
                        crate::_internal::analysis::transaction::StateChange::TransactionPermissivePolicy {
                            table,
                        } => {
                            let current_id = renamed_to_current
                                .get(table)
                                .cloned()
                                .unwrap_or_else(|| table.clone());
                            permissive_tables.insert(current_id);
                        }
                        _ => {}
                    }
                }
            }
            rls_entries.reverse();
            self.local.committed_rls_checks = rls_entries;
            self.local.committed_rls_permissive_tables = permissive_tables;
            while self.local.transactions.pop().is_some() {}
            self.restore_persistent_role_context();
            self.apply_on_commit_actions();
            // Committed relations become visible to other sessions and are no
            // longer scoped to an uncommitted transaction.
            for overlay in self.local.relations.values_mut() {
                if let RelationOverlay::Present(relation) = overlay {
                    relation.created_at_tx_depth = 0;
                }
            }
        }
        self.local.tx_added_enum_values.clear();
        self.local.tx_read_only = chained_read_only;
        self.local.transaction_aborted = false;
        if chain {
            self.local.transactions.push(TransactionFrame::root());
        }
        MutationResult::Applied
    }

    fn apply_on_commit_actions(&mut self) {
        let actions = self
            .local
            .relations
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                RelationOverlay::Present(relation)
                    if relation.persistence == Persistence::Temporary =>
                {
                    relation.on_commit.map(|action| (id.clone(), action))
                }
                _ => None,
            })
            .collect::<Vec<_>>();

        for (id, action) in actions {
            match action {
                OnCommitAction::PreserveRows => {}
                OnCommitAction::DeleteRows => {
                    if let Some(RelationOverlay::Present(relation)) =
                        self.local.relations.get_mut(&id)
                    {
                        relation.estimated_rows = Some(0);
                        relation.relpages = Some(0);
                    }
                }
                OnCommitAction::Drop => {
                    // PostgreSQL removes the temporary relation and all of
                    // its dependent local objects at commit.
                    let _ = self.apply_drop_table(
                        &DropTable {
                            ids: vec![id],
                            if_exists: false,
                            cascade: true,
                        },
                        None,
                    );
                }
            }
        }
    }

    /// PostgreSQL wraps each statement outside an explicit transaction in its
    /// own transaction, so ON COMMIT actions run after that statement.
    pub(crate) fn apply_implicit_commit_actions(&mut self) {
        if self.local.transactions.is_empty() && !self.local.transaction_aborted {
            self.apply_on_commit_actions();
        }
    }

    pub(super) fn apply_rollback_transaction(&mut self, chain: bool) -> MutationResult {
        self.local.script_locked_tables.clear();
        self.local.script_dml_targets.clear();
        self.local.committed_rls_checks.clear();
        self.local.committed_rls_permissive_tables.clear();
        if chain && self.local.transactions.is_empty() {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            return MutationResult::conflict(
                "ROLLBACK AND CHAIN can only be used in transaction blocks".to_string(),
            );
        }
        let chained_read_only = chain && self.local.tx_read_only;
        while let Some(frame) = self.local.transactions.pop() {
            self.rollback_frame(frame);
        }
        self.local.tx_added_enum_values.clear();
        self.local.tx_read_only = chained_read_only;
        self.local.transaction_aborted = false;
        if chain {
            self.local.transactions.push(TransactionFrame::root());
        }
        MutationResult::Applied
    }

    pub(super) fn apply_rollback_to_savepoint(
        &mut self,
        rollback: &RollbackToSavepointMutation,
    ) -> MutationResult {
        let Some(position) = self
            .local
            .transactions
            .iter()
            .rposition(|frame| frame.is_named_savepoint(&rollback.name))
        else {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            if !self.local.transactions.is_empty() {
                self.local.transaction_aborted = true;
            }
            return MutationResult::conflict(format!(
                "savepoint '{}' does not exist",
                rollback.name
            ));
        };
        let rolled_back = self.local.transactions.split_off(position + 1);
        for frame in rolled_back.into_iter().rev() {
            self.rollback_frame(frame);
        }
        let undo_log = std::mem::take(&mut self.local.transactions[position].undo_log);
        self.rollback_undo_log(undo_log);
        self.local.transaction_aborted = false;
        MutationResult::Applied
    }

    pub(super) fn apply_savepoint(&mut self, savepoint: &SavepointMutation) -> MutationResult {
        if self.local.transactions.is_empty() {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            return MutationResult::conflict(
                "SAVEPOINT can only be used in transaction blocks".to_string(),
            );
        }
        self.local
            .transactions
            .push(TransactionFrame::savepoint(savepoint.name.clone()));
        MutationResult::Applied
    }

    pub(super) fn apply_release_savepoint(
        &mut self,
        release: &ReleaseSavepointMutation,
    ) -> MutationResult {
        let Some(position) = self
            .local
            .transactions
            .iter()
            .rposition(|frame| frame.is_named_savepoint(&release.name))
        else {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            if !self.local.transactions.is_empty() {
                self.local.transaction_aborted = true;
            }
            return MutationResult::conflict(format!(
                "savepoint '{}' does not exist",
                release.name
            ));
        };
        if position == 0 {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            return MutationResult::conflict(format!(
                "savepoint '{}' is not inside a transaction",
                release.name
            ));
        }

        let released = self.local.transactions.split_off(position);
        let Some(outer) = self.local.transactions.last_mut() else {
            self.taint(EvidenceCode::TransactionStateUnknown, EvidenceScope::Chain);
            return MutationResult::conflict(format!(
                "savepoint '{}' is not inside a transaction",
                release.name
            ));
        };
        for frame in released {
            outer.undo_log.extend(frame.undo_log);
        }
        MutationResult::Applied
    }
}
