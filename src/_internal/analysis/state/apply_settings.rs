//! State transitions for session configuration (`SET search_path`, timeouts, `RESET`, `ALTER SYSTEM`)
//! and database-level DDL (`CREATE/ALTER/DROP DATABASE`).

use super::{AnalysisState, MutationResult};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{
    ResetSettingTarget, RoleFact, SearchPathTarget, TimeoutSetting, TimeoutSettingValue,
};
use crate::_internal::analysis::mutations::{
    AlterDatabaseMutation, CreateDatabaseMutation, DropDatabaseMutation,
};
use crate::_internal::analysis::mutations::{
    OpaqueMutation, SearchPathChange, TimeoutSettingChange,
};

impl AnalysisState {
    pub(super) fn apply_search_path(&mut self, change: &SearchPathChange) -> MutationResult {
        if change.local && self.local.transactions.is_empty() {
            return MutationResult::NoOp;
        }
        self.snapshot_search_path();
        self.snapshot_confidence();
        let template = match &change.target {
            SearchPathTarget::Default => self.local.default_search_path_template.clone(),
            SearchPathTarget::Current => self.local.search_path_template.clone(),
            SearchPathTarget::Schemas(schemas) => schemas.clone(),
        };
        self.local.search_path_template = template.clone();
        if !change.local {
            self.local.session_search_path_template = template;
        }
        self.refresh_role_sensitive_search_path();
        MutationResult::Applied
    }

    /// Validates and applies `SET [LOCAL]` changes to `lock_timeout`, `statement_timeout`, and `check_function_bodies`.
    pub(super) fn apply_timeout_setting(
        &mut self,
        change: &TimeoutSettingChange,
    ) -> MutationResult {
        // Allow `SET LOCAL check_function_bodies` even without an explicit `BEGIN`
        // so migration files wrapped by external runners do not trigger false body conflicts.
        if change.local
            && self.local.transactions.is_empty()
            && !matches!(change.setting, TimeoutSetting::CheckFunctionBodies)
        {
            return MutationResult::NoOp;
        }
        if matches!(
            change.setting,
            TimeoutSetting::CheckFunctionBodies | TimeoutSetting::TimeZone
        ) {
            let (default_val, effective_val) = match change.setting {
                TimeoutSetting::CheckFunctionBodies => (
                    self.local.check_function_bodies.default,
                    self.local.check_function_bodies.effective,
                ),
                TimeoutSetting::TimeZone => (
                    self.local.timezone_is_utc.default,
                    self.local.timezone_is_utc.effective,
                ),
                _ => unreachable!(),
            };
            let next = match &change.value {
                TimeoutSettingValue::Default => default_val,
                TimeoutSettingValue::Milliseconds(v) => *v != 0,
                TimeoutSettingValue::Current => effective_val,
                TimeoutSettingValue::Invalid(reason) => {
                    return MutationResult::conflict(reason.clone());
                }
            };
            self.snapshot_timeout_settings();
            let slot = match change.setting {
                TimeoutSetting::CheckFunctionBodies => &mut self.local.check_function_bodies,
                TimeoutSetting::TimeZone => &mut self.local.timezone_is_utc,
                _ => unreachable!(),
            };
            slot.effective = next;
            if !change.local {
                slot.session = next;
            }
            return MutationResult::Applied;
        }
        let next = match &change.value {
            TimeoutSettingValue::Default => match change.setting {
                TimeoutSetting::Lock => self.local.lock_timeout.default,
                TimeoutSetting::Statement => self.local.statement_timeout.default,
                TimeoutSetting::IdleInTransaction => {
                    self.local.idle_in_transaction_session_timeout.default
                }
                TimeoutSetting::Transaction => self.local.transaction_timeout.default,
                TimeoutSetting::CheckFunctionBodies | TimeoutSetting::TimeZone => {
                    unreachable!("boolean settings are handled before timeout value resolution")
                }
            },
            TimeoutSettingValue::Milliseconds(milliseconds) => Some(*milliseconds),
            TimeoutSettingValue::Current => match change.setting {
                TimeoutSetting::Lock => self.local.lock_timeout.effective,
                TimeoutSetting::Statement => self.local.statement_timeout.effective,
                TimeoutSetting::IdleInTransaction => {
                    self.local.idle_in_transaction_session_timeout.effective
                }
                TimeoutSetting::Transaction => self.local.transaction_timeout.effective,
                TimeoutSetting::CheckFunctionBodies | TimeoutSetting::TimeZone => {
                    unreachable!("boolean settings are handled before timeout value resolution")
                }
            },
            TimeoutSettingValue::Invalid(reason) => {
                return MutationResult::conflict(reason.clone());
            }
        };
        self.snapshot_timeout_settings();
        let setting = match change.setting {
            TimeoutSetting::Lock => &mut self.local.lock_timeout,
            TimeoutSetting::Statement => &mut self.local.statement_timeout,
            TimeoutSetting::IdleInTransaction => {
                &mut self.local.idle_in_transaction_session_timeout
            }
            TimeoutSetting::Transaction => &mut self.local.transaction_timeout,
            TimeoutSetting::CheckFunctionBodies | TimeoutSetting::TimeZone => {
                unreachable!("boolean settings are handled before timeout value resolution")
            }
        };
        setting.effective = next;
        if !change.local {
            setting.session = next;
        }
        MutationResult::Applied
    }

    pub(super) fn apply_validate_guc(&mut self, name: &str, value: Option<&str>) -> MutationResult {
        if self.pg_version().num().is_some_and(|v| v >= 190_000) {
            match name {
                "escape_string_warning" | "io_workers" => {
                    return MutationResult::conflict(format!(
                        "unrecognized configuration parameter \"{name}\""
                    ));
                }
                "standard_conforming_strings"
                    if value.is_some_and(|v| {
                        crate::_internal::analysis::settings::parse_guc_boolean(v) == Some(false)
                    }) =>
                {
                    return MutationResult::conflict(
                        "invalid value for parameter \"standard_conforming_strings\": off is not supported in PostgreSQL 19".to_string(),
                    );
                }
                _ => {}
            }
        }
        MutationResult::NoOp
    }

    pub(super) fn apply_reset_settings(&mut self, target: &ResetSettingTarget) -> MutationResult {
        if matches!(
            target,
            ResetSettingTarget::All | ResetSettingTarget::SearchPath
        ) {
            self.snapshot_search_path();
            self.snapshot_confidence();
            let template = self.local.default_search_path_template.clone();
            self.local.session_search_path_template = template.clone();
            self.local.search_path_template = template;
            self.refresh_role_sensitive_search_path();
        }
        if matches!(
            target,
            ResetSettingTarget::All
                | ResetSettingTarget::LockTimeout
                | ResetSettingTarget::StatementTimeout
                | ResetSettingTarget::IdleInTransactionSessionTimeout
                | ResetSettingTarget::TransactionTimeout
                | ResetSettingTarget::CheckFunctionBodies
                | ResetSettingTarget::TimeZone
        ) {
            self.snapshot_timeout_settings();
            if matches!(
                target,
                ResetSettingTarget::All | ResetSettingTarget::LockTimeout
            ) {
                self.local.lock_timeout.session = self.local.lock_timeout.default;
                self.local.lock_timeout.effective = self.local.lock_timeout.default;
            }
            if matches!(
                target,
                ResetSettingTarget::All | ResetSettingTarget::StatementTimeout
            ) {
                self.local.statement_timeout.session = self.local.statement_timeout.default;
                self.local.statement_timeout.effective = self.local.statement_timeout.default;
            }
            if matches!(
                target,
                ResetSettingTarget::All | ResetSettingTarget::IdleInTransactionSessionTimeout
            ) {
                self.local.idle_in_transaction_session_timeout.session =
                    self.local.idle_in_transaction_session_timeout.default;
                self.local.idle_in_transaction_session_timeout.effective =
                    self.local.idle_in_transaction_session_timeout.default;
            }
            if matches!(
                target,
                ResetSettingTarget::All | ResetSettingTarget::TransactionTimeout
            ) {
                self.local.transaction_timeout.session = self.local.transaction_timeout.default;
                self.local.transaction_timeout.effective = self.local.transaction_timeout.default;
            }
            if matches!(
                target,
                ResetSettingTarget::All | ResetSettingTarget::CheckFunctionBodies
            ) {
                self.local.check_function_bodies.session = self.local.check_function_bodies.default;
                self.local.check_function_bodies.effective =
                    self.local.check_function_bodies.default;
            }
            if matches!(
                target,
                ResetSettingTarget::All | ResetSettingTarget::TimeZone
            ) {
                self.local.timezone_is_utc.session = self.local.timezone_is_utc.default;
                self.local.timezone_is_utc.effective = self.local.timezone_is_utc.default;
            }
        }
        MutationResult::Applied
    }

    /// Switch the effective role and refresh role-sensitive search-path state.
    pub(super) fn apply_switch_role(
        &mut self,
        role: &Option<RoleFact>,
        local: bool,
        is_session_auth: bool,
    ) -> MutationResult {
        if local && self.local.transactions.is_empty() {
            return MutationResult::NoOp;
        }

        let (target_name, target_known) = if let Some(role) = role {
            let Some(identity) = self.role_fact_identity(role) else {
                return self.unresolved(EvidenceCode::UnresolvedReference);
            };
            identity
        } else if is_session_auth {
            (
                self.local.authenticated_role.clone(),
                self.local.authenticated_role_known,
            )
        } else {
            (
                self.local.session_role.clone(),
                self.local.session_role_known,
            )
        };
        let persistent_role_reset_target = if role.is_none() && !is_session_auth {
            Some((
                self.local.persistent_session_role.clone(),
                self.local.persistent_session_role_known,
            ))
        } else {
            None
        };

        let authorized = if role.is_none() {
            Some(true)
        } else if is_session_auth {
            self.can_set_session_authorization_to(&target_name)
        } else {
            self.can_set_role_to(&target_name)
        };
        match authorized {
            Some(false) => {
                return MutationResult::conflict(if self.present_role(&target_name).is_none() {
                    format!("role '{}' does not exist", target_name)
                } else {
                    format!("permission denied to set role '{}'", target_name)
                });
            }
            None => {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
            Some(true) => {}
        }

        self.snapshot_role_context();
        self.snapshot_search_path();
        self.snapshot_confidence();
        if is_session_auth {
            self.local.session_role = target_name.clone();
            self.local.session_role_known = target_known;
            self.local.current_role = target_name.clone();
            self.local.current_role_known = target_known;
            if !local {
                self.local.persistent_session_role = target_name.clone();
                self.local.persistent_session_role_known = target_known;
                self.local.persistent_current_role = target_name;
                self.local.persistent_current_role_known = target_known;
            }
        } else {
            self.local.current_role = target_name.clone();
            self.local.current_role_known = target_known;
            if !local {
                let (persistent_name, persistent_known) =
                    persistent_role_reset_target.unwrap_or((target_name, target_known));
                self.local.persistent_current_role = persistent_name;
                self.local.persistent_current_role_known = persistent_known;
            }
        }
        self.refresh_role_sensitive_search_path();
        MutationResult::Applied
    }

    pub(super) fn apply_opaque(&mut self, opaque: &OpaqueMutation) -> MutationResult {
        if let OpaqueMutation::SyntaxConflict(reason) = opaque {
            return MutationResult::conflict(reason.clone());
        }
        let code = match opaque {
            OpaqueMutation::UnsupportedStatement => EvidenceCode::UnsupportedStatement,
            OpaqueMutation::UnresolvedReference { .. } => EvidenceCode::UnresolvedReference,
            _ => EvidenceCode::UnsupportedSemantics,
        };
        self.taint(code, EvidenceScope::Chain);
        MutationResult::Applied
    }

    pub(super) fn apply_check_timeouts(&mut self) -> MutationResult {
        MutationResult::Applied
    }

    pub(super) fn apply_create_database(
        &mut self,
        _create_database: &CreateDatabaseMutation,
    ) -> MutationResult {
        if self.in_transaction() {
            return MutationResult::conflict(
                "CREATE DATABASE cannot run inside a transaction block".to_string(),
            );
        }
        // Database objects are outside the current-database schema model.
        // Keep the mutation available to database-specific rules, but do not
        // claim an exact catalog state transition.
        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        MutationResult::Applied
    }

    pub(super) fn apply_alter_database(
        &mut self,
        alter_database: &AlterDatabaseMutation,
    ) -> MutationResult {
        if matches!(
            alter_database.action,
            crate::_internal::analysis::facts::AlterDatabaseAction::TablespaceChange { .. }
        ) && self.in_transaction()
        {
            return MutationResult::conflict(
                "ALTER DATABASE SET TABLESPACE cannot run inside a transaction block".to_string(),
            );
        }
        if matches!(
            alter_database.action,
            crate::_internal::analysis::facts::AlterDatabaseAction::RefreshCollationVersion
        ) && let Some(version) = self.pg_version().num()
            && version < 150_000
        {
            return MutationResult::conflict(format!(
                "ALTER DATABASE ... REFRESH COLLATION VERSION requires PostgreSQL 15 or later, but the baseline reports {version}"
            ));
        }
        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        MutationResult::Applied
    }

    pub(super) fn apply_drop_database(
        &mut self,
        _drop_database: &DropDatabaseMutation,
    ) -> MutationResult {
        if self.in_transaction() {
            return MutationResult::conflict(
                "DROP DATABASE cannot run inside a transaction block".to_string(),
            );
        }
        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        MutationResult::Applied
    }
}
