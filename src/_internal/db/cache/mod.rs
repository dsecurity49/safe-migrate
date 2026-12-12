//! Versioned baseline catalog cache (`DbCache` and `DbCacheVersioned`) and baseline cache structures.
//!
//! Decodes bincode/JSON cache payloads, migrates supported format versions, and validates semantic
//! catalog invariants before hydrating [`crate::_internal::analysis::state::AnalysisState`].

use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;
use crate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use crate::_internal::model::extension::{ExtensionMemberKind, ExtensionState};
use crate::_internal::model::function::FunctionState;
use crate::_internal::model::relation::{RelationKind, RelationState};
use crate::_internal::model::replication::{PublicationState, SubscriptionState};
use crate::_internal::model::role::{RoleMembershipGrantor, RoleState};
use crate::_internal::model::schema::SchemaState;
use crate::_internal::model::sequence::{SequenceKind, SequenceState};
use crate::_internal::model::trigger::TriggerEnableMode;
use crate::_internal::model::types::{TypeKind, TypeState};
use serde::{Deserialize, Serialize};

use crate::_internal::model::index::IndexDefinition;
use std::collections::{BTreeSet, HashMap, HashSet};

mod coverage;
mod entries;
#[cfg(test)]
mod tests;
mod validate;
pub(crate) use coverage::*;
pub(crate) use entries::*;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct CacheMetadata {
    /// Seconds since the Unix epoch when `safe-migrate sync` assembled this
    /// baseline. `None` represents a cache written before provenance support.
    pub created_at_unix_secs: Option<u64>,
    /// Whether all scope-boundary dependency queries completed in the same
    /// repeatable-read synchronization transaction. This is deliberately
    /// explicit: timestamps identify age, not catalog-query completeness.
    #[serde(default)]
    pub boundary_queries_complete: bool,
    /// PostgreSQL database name only; connection credentials and host details
    /// are deliberately never stored in a cache.
    pub source_database: Option<String>,
    /// Session role used when the cache was synchronized. This is needed to
    /// resolve PostgreSQL's special `$user` search-path entry.
    pub source_role: Option<String>,
    /// `SESSION_USER` at synchronization time. This remains distinct from
    /// `source_role` when the connection has selected another effective role.
    pub source_session_role: Option<String>,
    /// Parsed `search_path` setting before PostgreSQL expands `$user`.
    pub source_search_path: Option<Vec<String>>,
    /// Every schema that existed at sync time, before the scope filter. A
    /// default search-path entry absent here named no schema then, which
    /// PostgreSQL skips rather than resolving.
    pub source_existing_schemas: Option<Vec<String>>,
    /// Effective `lock_timeout` observed on the fresh synchronization
    /// connection, normalized to milliseconds. PostgreSQL uses zero to mean
    /// that the timeout is disabled.
    pub source_lock_timeout_ms: u64,
    /// Effective `statement_timeout` observed on the fresh synchronization
    /// connection, normalized to milliseconds. PostgreSQL uses zero to mean
    /// that the timeout is disabled.
    pub source_statement_timeout_ms: u64,
    /// Explicit schema scope passed to sync. `None` means all non-system
    /// schemas were requested.
    pub schemas: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DbCache {
    pub pg_version_num: Option<u32>,
    pub metadata: CacheMetadata,
    pub coverage: CatalogCoverage,
    pub search_path: Vec<String>,
    pub relations: HashMap<ObjectId, RelationState>,
    pub foreign_keys: Vec<ForeignKeyCache>,
    pub indexes: Vec<IndexCache>,
    pub constraints: Vec<ConstraintState>,
    pub constraint_keys: Vec<ConstraintKeyCache>,
    pub constraint_dependencies: Vec<ConstraintDependencyCache>,
    pub generated_column_dependencies: Vec<GeneratedColumnDependencyCache>,
    pub default_sequence_dependencies: Vec<DefaultSequenceDependencyCache>,
    pub triggers: Vec<TriggerCache>,
    pub functions: HashMap<ObjectId, FunctionState>,
    pub types: HashMap<ObjectId, TypeState>,
    pub roles: HashMap<ObjectId, RoleState>,
    /// Grantor provenance for role memberships, used by membership CASCADE.
    /// PostgreSQL bookkeeping allows several records per (member, role) pair,
    /// one per grantor, each carrying its own option flags.
    #[serde(default)]
    pub role_membership_grantors: Vec<RoleMembershipGrantor>,
    /// True only when the synchronizer queried every membership grantor row.
    #[serde(default)]
    pub role_membership_grantors_complete: bool,
    /// The cluster's bootstrap superuser (the role PostgreSQL 16+ attributes
    /// implicit superuser-issued role grants to, via `BOOTSTRAP_SUPERUSERID`).
    /// Absent when a programmatic cache did not record it.
    #[serde(default)]
    pub bootstrap_superuser: Option<String>,
    pub schemas: HashMap<String, SchemaState>,
    /// Built-in types of the synchronized cluster, derived from `pg_type`.
    ///
    /// `None` when no baseline was synchronized, which is distinct from an
    /// empty catalogue: the former means "unknown", the latter cannot occur
    /// against a real server.
    pub builtin_types: Option<BuiltinTypeCatalogue>,
    pub opclasses: Option<crate::_internal::model::opclass::OpclassCatalogue>,
    /// Collations of the synchronized cluster, as `pg_collation` records them.
    ///
    /// `None` when no baseline was synchronized, which is distinct from an
    /// empty catalogue: written collations stay unresolved rather than
    /// equated.
    pub collations: Option<crate::_internal::model::collation::CollationCatalogue>,
    /// The cluster's implicit casts, from `pg_cast`. `None` when unsynchronized.
    pub casts: Option<crate::_internal::model::cast::CastCatalogue>,
    /// The built-in `pg_catalog` aggregate signatures. `None` when unsynchronized.
    pub aggregates: Option<crate::_internal::model::aggregate::AggregateCatalogue>,
    pub sequences: HashMap<ObjectId, SequenceState>,
    /// PostgreSQL extensions, keyed by extension name. Extensions are
    /// database-global, unlike every schema-scoped catalog family.
    pub extensions: HashMap<String, ExtensionState>,
    pub dependencies: Vec<ViewDependencyCache>,
    /// Dependencies from a view to a routine or type, which the relation
    /// dependency rows cannot express.
    pub view_object_dependencies: Vec<ViewObjectDependencyCache>,
    /// Every observed cross-scope dependency edge, tagged with the catalog
    /// family of the in-scope endpoint. Scoped destructive transitions stay
    /// conservative for these identities; an absent entry means no external
    /// dependent was observed when the boundary query ran.
    pub scoped_external_dependencies: Vec<ScopedDependencyEdge>,
    /// Schemas outside the synchronized scope that depend on an in-scope object
    /// through a catalog class this build does not model as an object, such as
    /// an operator. They cannot be attributed to a catalog family, but a
    /// consumer still has to be told that widening the scope would change the
    /// answer.
    pub external_referencing_schemas: Vec<String>,
    pub inheritances: Vec<InheritanceCache>,
    pub index_attachments: Vec<IndexAttachmentCache>,
    pub publications: HashMap<String, PublicationState>,
    pub subscriptions: HashMap<String, SubscriptionState>,
    #[serde(skip)]
    pub routine_dependencies: Vec<RoutineDependencyCache>,
    #[serde(skip)]
    pub routine_dependencies_complete: bool,
    #[serde(skip)]
    pub statistics_routines: std::collections::BTreeMap<ObjectId, Vec<ObjectId>>,
    #[serde(skip)]
    pub trigger_timing_events: std::collections::BTreeMap<ObjectId, u8>,
    #[serde(skip)]
    pub database_default_tablespace: Option<String>,
    #[serde(skip)]
    pub publication_rel_columns: std::collections::BTreeMap<(String, ObjectId), BTreeSet<String>>,
    #[serde(skip)]
    pub logical_replication_slots: Vec<LogicalReplicationSlotCache>,
    #[serde(skip)]
    pub subscription_relations: std::collections::BTreeMap<String, Vec<SubscriptionRelCache>>,
    #[serde(skip)]
    pub server_timezone_is_utc: Option<bool>,
    #[serde(skip)]
    pub capability_bits: u64,
}

// Durable cache layout version.
//
// Any change to the fields of `DbCache` or `DbCacheVersioned` requires bumping
// this: bincode carries no field names, so bytes are laid out exactly as the
// current definitions describe. The header encodes the same number, and the
// magic must stay one digit wide or the fixed-size prefix read breaks.
pub(crate) const CACHE_FORMAT_VERSION: u32 = 12;

/// Current durable cache header. V12 adds parsed catalog index predicates and
/// expression keys; V11 added extension membership and the full
/// type/domain/sequence state.
pub(crate) const CACHE_MAGIC: &[u8] = b"SMCACHE12";

// The prefix read in `api.rs` consumes a fixed number of bytes, so the magic
// must stay the same width as the version grows. Two version digits fit.
const _: () = assert!(
    CACHE_MAGIC.len() == 9,
    "the cache magic must stay 9 bytes; a wider version needs a new prefix read"
);

/// Typed extension payload appended in Cache V12.1 while keeping the major V12
/// (`SMCACHE12`) header and `DbCache` base layout backward-compatible with V12.0.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CacheExtensionV12_1 {
    pub casts: Vec<crate::_internal::model::cast::CastEntry>,
    pub routine_dependencies: Vec<RoutineDependencyCache>,
    #[serde(default)]
    pub routine_metadata: std::collections::BTreeMap<ObjectId, RoutineMetadataCache>,
    #[serde(default)]
    pub statistics_owners: std::collections::BTreeMap<ObjectId, ObjectId>,
    #[serde(default)]
    pub statistics_routines: std::collections::BTreeMap<ObjectId, Vec<ObjectId>>,
}

/// Typed extension payload appended in Cache V12.2 (`SMCACHE12` minor version 2)
/// while keeping `V12` and `V12_1` bincode layouts decodable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CacheExtensionV12_2 {
    #[serde(default)]
    pub on_delete_cascade_fks: std::collections::BTreeMap<ObjectId, BTreeSet<String>>,
    #[serde(default)]
    pub on_update_cascade_fks: std::collections::BTreeMap<ObjectId, BTreeSet<String>>,
    #[serde(default)]
    pub trigger_timing_events: std::collections::BTreeMap<ObjectId, u8>,
    #[serde(default)]
    pub database_default_tablespace: Option<String>,
    #[serde(default)]
    pub policy_commands: std::collections::BTreeMap<
        ObjectId,
        std::collections::BTreeMap<String, crate::_internal::analysis::facts::PolicyCommand>,
    >,
}

/// Additive V12.3 cache extension preserving policy column dependencies without
/// changing the V12.2 wire layout.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CacheExtensionV12_3 {
    #[serde(default)]
    pub policy_columns:
        std::collections::BTreeMap<ObjectId, std::collections::BTreeMap<String, BTreeSet<String>>>,
}

pub(crate) const CAPABILITY_PUB_REL_COLUMNS: u64 = 1 << 0;
pub(crate) const CAPABILITY_LOGICAL_SLOTS: u64 = 1 << 1;
pub(crate) const CAPABILITY_SUB_RELS: u64 = 1 << 2;
pub(crate) const CAPABILITY_SERVER_TIMEZONE: u64 = 1 << 3;
pub(crate) const CAPABILITY_COLUMN_STATS: u64 = 1 << 4;

/// Additive V12.4 cache extension adding publication relation column dependencies,
/// logical replication slots, subscription relation sync states, and server UTC timezone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CacheExtensionV12_4 {
    #[serde(default)]
    pub publication_rel_columns: std::collections::BTreeMap<(String, ObjectId), BTreeSet<String>>,
    #[serde(default)]
    pub logical_replication_slots: Vec<LogicalReplicationSlotCache>,
    #[serde(default)]
    pub subscription_relations: std::collections::BTreeMap<String, Vec<SubscriptionRelCache>>,
    #[serde(default)]
    pub server_timezone_is_utc: Option<bool>,
    #[serde(default)]
    pub capability_bits: u64,
}

/// Additive V12.5 cache extension persisting per-column `pg_stats` summaries
/// without changing the V12.4 wire layout.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct CacheExtensionV12_5 {
    #[serde(default)]
    pub column_stats: std::collections::BTreeMap<
        (ObjectId, String),
        crate::_internal::model::column::ColumnStatsCache,
    >,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum DbCacheVersioned {
    // Unit variants reserve the historic bincode discriminants. The reader
    // rejects non-current headers before decoding, so legacy layouts are not part
    // of the production model and cannot be converted accidentally.
    V1,
    V2,
    V3,
    V4,
    V5(Box<DbCache>),
    V6(Box<DbCache>),
    V7(Box<DbCache>),
    V8(Box<DbCache>),
    V9(Box<DbCache>),
    V10(Box<DbCache>),
    V11(Box<DbCache>),
    V12(Box<DbCache>),
    V12_1(Box<DbCache>, CacheExtensionV12_1),
    V12_2(Box<DbCache>, CacheExtensionV12_1, CacheExtensionV12_2),
    V12_3(
        Box<DbCache>,
        CacheExtensionV12_1,
        CacheExtensionV12_2,
        CacheExtensionV12_3,
    ),
    V12_4(
        Box<DbCache>,
        CacheExtensionV12_1,
        CacheExtensionV12_2,
        CacheExtensionV12_3,
        CacheExtensionV12_4,
    ),
    V12_5(
        Box<DbCache>,
        CacheExtensionV12_1,
        CacheExtensionV12_2,
        CacheExtensionV12_3,
        CacheExtensionV12_4,
        CacheExtensionV12_5,
    ),
}

impl DbCacheVersioned {
    /// The variant this build writes. Naming it in one place keeps a format
    /// bump from silently leaving a writer or a fixture on a stale layout.
    pub(crate) fn current(cache: DbCache) -> Self {
        let routine_metadata = cache
            .functions
            .iter()
            .filter_map(|(id, func)| {
                if func.owner.is_none()
                    && func.dependent_extensions.is_empty()
                    && func.support_function.is_none()
                {
                    return None;
                }
                Some((
                    id.clone(),
                    RoutineMetadataCache {
                        owner: func.owner.clone(),
                        dependent_extensions: func.dependent_extensions.clone(),
                        support_function: func.support_function.clone(),
                    },
                ))
            })
            .collect();
        let statistics_owners = cache
            .relations
            .values()
            .flat_map(|rel| rel.extended_statistics.values())
            .filter_map(|stat| {
                stat.owner
                    .as_ref()
                    .map(|owner| (stat.id.clone(), owner.clone()))
            })
            .collect();
        let on_delete_cascade_fks = cache
            .relations
            .iter()
            .filter_map(|(id, rel)| {
                if rel.on_delete_cascade_fks.is_empty() {
                    None
                } else {
                    Some((
                        id.clone(),
                        rel.on_delete_cascade_fks.iter().cloned().collect(),
                    ))
                }
            })
            .collect();
        let on_update_cascade_fks = cache
            .relations
            .iter()
            .filter_map(|(id, rel)| {
                if rel.on_update_cascade_fks.is_empty() {
                    None
                } else {
                    Some((
                        id.clone(),
                        rel.on_update_cascade_fks.iter().cloned().collect(),
                    ))
                }
            })
            .collect();
        let policy_commands = cache
            .relations
            .iter()
            .filter_map(|(id, rel)| {
                if rel.policy_commands.is_empty() {
                    None
                } else {
                    Some((
                        id.clone(),
                        rel.policy_commands
                            .iter()
                            .map(|(k, v)| (k.clone(), *v))
                            .collect(),
                    ))
                }
            })
            .collect();
        let ext_12_1 = CacheExtensionV12_1 {
            casts: cache
                .casts
                .as_ref()
                .map(|c| c.entries())
                .unwrap_or_default(),
            routine_dependencies: cache.routine_dependencies.clone(),
            routine_metadata,
            statistics_owners,
            statistics_routines: cache.statistics_routines.clone(),
        };
        let policy_columns = cache
            .relations
            .iter()
            .filter_map(|(id, rel)| {
                if rel.policy_columns.is_empty() {
                    None
                } else {
                    Some((
                        id.clone(),
                        rel.policy_columns
                            .iter()
                            .map(|(k, cols)| (k.clone(), cols.iter().cloned().collect()))
                            .collect(),
                    ))
                }
            })
            .collect();
        let ext_12_2 = CacheExtensionV12_2 {
            on_delete_cascade_fks,
            on_update_cascade_fks,
            trigger_timing_events: cache.trigger_timing_events.clone(),
            database_default_tablespace: cache.database_default_tablespace.clone(),
            policy_commands,
        };
        let ext_12_3 = CacheExtensionV12_3 { policy_columns };
        let mut column_stats = std::collections::BTreeMap::new();
        for (rel_id, rel) in &cache.relations {
            for (col_name, stats) in &rel.column_stats {
                if !stats.is_empty() {
                    column_stats.insert((rel_id.clone(), col_name.clone()), stats.clone());
                }
            }
        }
        let ext_12_4 = CacheExtensionV12_4 {
            publication_rel_columns: cache.publication_rel_columns.clone(),
            logical_replication_slots: cache.logical_replication_slots.clone(),
            subscription_relations: cache.subscription_relations.clone(),
            server_timezone_is_utc: cache.server_timezone_is_utc,
            capability_bits: cache.capability_bits,
        };
        let ext_12_5 = CacheExtensionV12_5 { column_stats };
        DbCacheVersioned::V12_5(
            Box::new(cache),
            ext_12_1,
            ext_12_2,
            ext_12_3,
            ext_12_4,
            ext_12_5,
        )
    }

    /// Returns the numeric schema-cache format version tag for this serialized payload.
    pub(crate) fn format_version(&self) -> u32 {
        match self {
            DbCacheVersioned::V1 => 1,
            DbCacheVersioned::V2 => 2,
            DbCacheVersioned::V3 => 3,
            DbCacheVersioned::V4 => 4,
            DbCacheVersioned::V5(_) => 5,
            DbCacheVersioned::V6(_) => 6,
            DbCacheVersioned::V7(_) => 7,
            DbCacheVersioned::V8(_) => 8,
            DbCacheVersioned::V9(_) => 9,
            DbCacheVersioned::V10(_) => 10,
            DbCacheVersioned::V11(_) => 11,
            DbCacheVersioned::V12(_)
            | DbCacheVersioned::V12_1(_, _)
            | DbCacheVersioned::V12_2(_, _, _)
            | DbCacheVersioned::V12_3(_, _, _, _)
            | DbCacheVersioned::V12_4(_, _, _, _, _)
            | DbCacheVersioned::V12_5(_, _, _, _, _, _) => 12,
        }
    }

    pub(crate) fn minor_version(&self) -> u32 {
        match self {
            DbCacheVersioned::V12_1(_, _) => 1,
            DbCacheVersioned::V12_2(_, _, _) => 2,
            DbCacheVersioned::V12_3(_, _, _, _) => 3,
            DbCacheVersioned::V12_4(_, _, _, _, _) => 4,
            DbCacheVersioned::V12_5(_, _, _, _, _, _) => 5,
            _ => 0,
        }
    }

    fn apply_ext_12_1(c: &mut DbCache, ext: CacheExtensionV12_1) -> Result<(), String> {
        if let Some(casts) = c.casts.as_mut() {
            casts.validate_and_hydrate_extension_entries(ext.casts)?;
        } else if !ext.casts.is_empty() {
            return Err(
                "cache extension carries cast entries without a base cast catalogue".to_string(),
            );
        }
        c.routine_dependencies = ext.routine_dependencies;
        c.routine_dependencies_complete = true;
        for (id, meta) in ext.routine_metadata {
            let Some(func) = c.functions.get_mut(&id) else {
                return Err(format!(
                    "cache routine metadata references missing routine '{id}'"
                ));
            };
            if let Some(ref owner) = meta.owner
                && (!owner.schema.is_empty() || owner.name.trim().is_empty())
            {
                return Err(format!(
                    "cache routine metadata for '{id}' has invalid owner identity"
                ));
            }
            if meta
                .dependent_extensions
                .iter()
                .any(|ext_name| ext_name.trim().is_empty())
            {
                return Err(format!(
                    "cache routine metadata for '{id}' has an empty extension name"
                ));
            }
            if let Some(ref support) = meta.support_function
                && (support.schema.trim().is_empty()
                    || support.name.trim().is_empty()
                    || support.inferred_schema)
            {
                return Err(format!(
                    "cache routine metadata for '{id}' has invalid support function identity"
                ));
            }
            func.owner = meta.owner;
            func.dependent_extensions = meta.dependent_extensions;
            func.support_function = meta.support_function;
        }
        for (stats_id, owner) in ext.statistics_owners {
            if !owner.schema.is_empty() || owner.name.trim().is_empty() {
                return Err(format!(
                    "cache statistics owner for '{stats_id}' has invalid owner identity"
                ));
            }
            let Some(stat) = c
                .relations
                .values_mut()
                .find_map(|rel| rel.extended_statistics.get_mut(&stats_id))
            else {
                return Err(format!(
                    "cache statistics owner references missing statistics object '{stats_id}'"
                ));
            };
            stat.owner = Some(owner);
        }
        for (stats_id, routines) in &ext.statistics_routines {
            if !c
                .relations
                .values()
                .any(|rel| rel.extended_statistics.contains_key(stats_id))
            {
                return Err(format!(
                    "cache statistics routine dependency references missing statistics object '{stats_id}'"
                ));
            }
            if routines.iter().any(|r| {
                r.schema.trim().is_empty() || r.name.trim().is_empty() || r.inferred_schema
            }) {
                return Err(format!(
                    "cache statistics routine dependency for '{stats_id}' has invalid routine identity"
                ));
            }
        }
        c.statistics_routines = ext.statistics_routines;
        Ok(())
    }

    /// Upgrades a versioned cache payload into the current [`DbCache`] structure or rejects retired cache versions.
    fn apply_ext_12_2(c: &mut DbCache, ext_12_2: CacheExtensionV12_2) {
        for (table_id, fks) in ext_12_2.on_delete_cascade_fks {
            if let Some(rel) = c.relations.get_mut(&table_id) {
                rel.on_delete_cascade_fks.extend(fks);
            }
        }
        for (table_id, fks) in ext_12_2.on_update_cascade_fks {
            if let Some(rel) = c.relations.get_mut(&table_id) {
                rel.on_update_cascade_fks.extend(fks);
            }
        }
        for (table_id, commands) in ext_12_2.policy_commands {
            if let Some(rel) = c.relations.get_mut(&table_id) {
                rel.policy_commands.extend(commands);
            }
        }
        c.trigger_timing_events = ext_12_2.trigger_timing_events;
        c.database_default_tablespace = ext_12_2.database_default_tablespace;
    }

    fn apply_ext_12_3(c: &mut DbCache, ext_12_3: CacheExtensionV12_3) {
        for (table_id, pol_cols) in ext_12_3.policy_columns {
            if let Some(rel) = c.relations.get_mut(&table_id) {
                for (pol, cols) in pol_cols {
                    rel.policy_columns.entry(pol).or_default().extend(cols);
                }
            }
        }
    }

    fn apply_ext_12_4(c: &mut DbCache, ext_12_4: CacheExtensionV12_4) {
        c.publication_rel_columns = ext_12_4.publication_rel_columns;
        c.logical_replication_slots = ext_12_4.logical_replication_slots;
        c.subscription_relations = ext_12_4.subscription_relations;
        c.server_timezone_is_utc = ext_12_4.server_timezone_is_utc;
        c.capability_bits = ext_12_4.capability_bits;
    }

    fn apply_ext_12_5(c: &mut DbCache, ext_12_5: CacheExtensionV12_5) -> Result<(), String> {
        for ((rel_id, col_name), stats) in ext_12_5.column_stats {
            let Some(rel) = c.relations.get_mut(&rel_id) else {
                return Err(format!(
                    "column_stats references unknown relation '{}'",
                    rel_id
                ));
            };
            rel.column_stats.insert(col_name, stats);
        }
        Ok(())
    }

    pub(crate) fn into_cache(self) -> Result<DbCache, String> {
        match self {
            DbCacheVersioned::V1
            | DbCacheVersioned::V2
            | DbCacheVersioned::V3
            | DbCacheVersioned::V4
            | DbCacheVersioned::V5(_)
            | DbCacheVersioned::V6(_)
            | DbCacheVersioned::V7(_)
            | DbCacheVersioned::V8(_)
            | DbCacheVersioned::V9(_)
            | DbCacheVersioned::V10(_)
            | DbCacheVersioned::V11(_) => Err(
                "This cache format is unsupported. Run `safe-migrate sync` to rebuild it."
                    .to_string(),
            ),
            DbCacheVersioned::V12(mut c) => {
                if let Some(casts) = c.casts.as_mut() {
                    casts.clear_full_cast_coverage();
                }
                c.routine_dependencies_complete = false;
                c.validate_semantics()?;
                Ok(*c)
            }
            DbCacheVersioned::V12_1(mut c, ext) => {
                Self::apply_ext_12_1(&mut c, ext)?;
                c.validate_semantics()?;
                Ok(*c)
            }
            DbCacheVersioned::V12_2(mut c, ext_12_1, ext_12_2) => {
                Self::apply_ext_12_1(&mut c, ext_12_1)?;
                Self::apply_ext_12_2(&mut c, ext_12_2);
                c.validate_semantics()?;
                Ok(*c)
            }
            DbCacheVersioned::V12_3(mut c, ext_12_1, ext_12_2, ext_12_3) => {
                Self::apply_ext_12_1(&mut c, ext_12_1)?;
                Self::apply_ext_12_2(&mut c, ext_12_2);
                Self::apply_ext_12_3(&mut c, ext_12_3);
                c.validate_semantics()?;
                Ok(*c)
            }
            DbCacheVersioned::V12_4(mut c, ext_12_1, ext_12_2, ext_12_3, ext_12_4) => {
                Self::apply_ext_12_1(&mut c, ext_12_1)?;
                Self::apply_ext_12_2(&mut c, ext_12_2);
                Self::apply_ext_12_3(&mut c, ext_12_3);
                Self::apply_ext_12_4(&mut c, ext_12_4);
                c.validate_semantics()?;
                Ok(*c)
            }
            DbCacheVersioned::V12_5(mut c, ext_12_1, ext_12_2, ext_12_3, ext_12_4, ext_12_5) => {
                Self::apply_ext_12_1(&mut c, ext_12_1)?;
                Self::apply_ext_12_2(&mut c, ext_12_2);
                Self::apply_ext_12_3(&mut c, ext_12_3);
                Self::apply_ext_12_4(&mut c, ext_12_4);
                Self::apply_ext_12_5(&mut c, ext_12_5)?;
                c.validate_semantics()?;
                Ok(*c)
            }
        }
    }
}

impl Default for DbCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DbCache {
    pub(crate) fn new() -> Self {
        Self {
            pg_version_num: None,
            metadata: CacheMetadata::default(),
            coverage: CatalogCoverage::default(),
            search_path: vec!["public".to_string()],
            relations: HashMap::new(),
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            constraints: Vec::new(),
            constraint_keys: Vec::new(),
            constraint_dependencies: Vec::new(),
            generated_column_dependencies: Vec::new(),
            default_sequence_dependencies: Vec::new(),
            triggers: Vec::new(),
            functions: HashMap::new(),
            types: HashMap::new(),
            roles: HashMap::new(),
            role_membership_grantors: Vec::new(),
            role_membership_grantors_complete: false,
            bootstrap_superuser: None,
            schemas: HashMap::new(),
            builtin_types: None,
            opclasses: None,
            collations: None,
            casts: None,
            aggregates: None,
            sequences: HashMap::new(),
            extensions: HashMap::new(),
            dependencies: Vec::new(),
            view_object_dependencies: Vec::new(),
            scoped_external_dependencies: Vec::new(),
            external_referencing_schemas: Vec::new(),
            inheritances: Vec::new(),
            index_attachments: Vec::new(),
            publications: HashMap::new(),
            subscriptions: HashMap::new(),
            routine_dependencies: Vec::new(),
            routine_dependencies_complete: true,
            statistics_routines: std::collections::BTreeMap::new(),
            trigger_timing_events: std::collections::BTreeMap::new(),
            database_default_tablespace: None,
            publication_rel_columns: std::collections::BTreeMap::new(),
            logical_replication_slots: Vec::new(),
            subscription_relations: std::collections::BTreeMap::new(),
            server_timezone_is_utc: None,
            capability_bits: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_baseline(&mut self, id: ObjectId, state: RelationState) {
        self.relations.insert(id, state);
    }

    pub(crate) fn baseline_relations(&self) -> impl Iterator<Item = (&ObjectId, &RelationState)> {
        self.relations.iter()
    }
}
