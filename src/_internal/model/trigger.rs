//! Table trigger and event trigger catalog models ([`TriggerState`], [`TriggerOverlay`], [`TriggerEnableMode`]).

use crate::_internal::ast::identifiers::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum TriggerEnableMode {
    Disabled,
    #[default]
    Origin,
    Replica,
    Always,
}

impl TriggerEnableMode {
    #[cfg(feature = "sync")]
    pub(crate) fn from_pg_code(code: &str) -> Option<Self> {
        match code {
            "D" => Some(Self::Disabled),
            "O" => Some(Self::Origin),
            "R" => Some(Self::Replica),
            "A" => Some(Self::Always),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct TriggerState {
    /// PostgreSQL trigger names are scoped to their table, not their schema.
    /// `id` is an internal composite key; retain the display name separately
    /// for matching ALTER/DROP TRIGGER statements and diagnostics.
    pub name: String,
    pub id: ObjectId,
    pub table_id: ObjectId,
    pub function_id: ObjectId,
    #[serde(default)]
    pub row_level: bool,
    /// Bitmask of `(tgtype & 2) <> 0` (`BEFORE`), `(tgtype & 64) <> 0` (`INSTEAD OF`),
    /// `(tgtype & 4) <> 0` (`INSERT`), `(tgtype & 8) <> 0` (`DELETE`),
    /// `(tgtype & 16) <> 0` (`UPDATE`), `(tgtype & 32) <> 0` (`TRUNCATE`).
    /// `0` means timing/event metadata was not recorded (e.g., from an unextended cache),
    /// in which case row-modification checks remain conservative.
    #[serde(default)]
    pub timing_event_mask: u8,
    /// The parent trigger whose partition clone this trigger represents.
    #[serde(default)]
    pub parent_trigger_id: Option<ObjectId>,
    pub enabled_mode: TriggerEnableMode,
    pub generation: u64,
    #[serde(default)]
    pub update_of_columns: Vec<String>,
    #[serde(default)]
    pub when_columns: Vec<String>,
    #[serde(default)]
    pub is_constraint: bool,
}

impl TriggerState {
    pub(crate) const MASK_BEFORE: u8 = 1 << 0;
    pub(crate) const MASK_INSTEAD_OF: u8 = 1 << 1;
    pub(crate) const MASK_INSERT: u8 = 1 << 2;
    pub(crate) const MASK_UPDATE: u8 = 1 << 3;
    pub(crate) const MASK_DELETE: u8 = 1 << 4;
    pub(crate) const MASK_TRUNCATE: u8 = 1 << 5;
    pub(crate) const MASK_TRANSITION_TABLES: u8 = 1 << 6;
    pub(crate) const MASK_KNOWN: u8 = 1 << 7;

    pub(crate) fn fires_in_default_session(&self) -> bool {
        matches!(
            self.enabled_mode,
            TriggerEnableMode::Origin | TriggerEnableMode::Always
        )
    }

    pub(crate) fn can_modify_row_for(&self, is_insert: bool, is_update: bool) -> bool {
        if !self.row_level || !self.fires_in_default_session() {
            return false;
        }
        if (self.timing_event_mask & Self::MASK_KNOWN) == 0 {
            return true;
        }
        let is_before_or_instead =
            (self.timing_event_mask & (Self::MASK_BEFORE | Self::MASK_INSTEAD_OF)) != 0;
        if !is_before_or_instead {
            return false;
        }
        if is_insert && (self.timing_event_mask & Self::MASK_INSERT) != 0 {
            return true;
        }
        if is_update && (self.timing_event_mask & Self::MASK_UPDATE) != 0 {
            return true;
        }
        false
    }

    pub(crate) fn can_intercept_view_dml(
        &self,
        is_insert: bool,
        is_update: bool,
        is_delete: bool,
    ) -> bool {
        if !self.row_level || !self.fires_in_default_session() {
            return false;
        }
        if (self.timing_event_mask & Self::MASK_KNOWN) == 0 {
            return true;
        }
        let is_instead = (self.timing_event_mask & Self::MASK_INSTEAD_OF) != 0;
        if !is_instead {
            return false;
        }
        (is_insert && (self.timing_event_mask & Self::MASK_INSERT) != 0)
            || (is_update && (self.timing_event_mask & Self::MASK_UPDATE) != 0)
            || (is_delete && (self.timing_event_mask & Self::MASK_DELETE) != 0)
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TriggerOverlay {
    Present(TriggerState),
    Dropped,
}
