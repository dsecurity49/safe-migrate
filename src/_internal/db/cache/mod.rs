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

pub(crate) mod ordered_serde {
    use serde::ser::{SerializeMap, SerializeSeq};
    use serde::{Serialize, Serializer};
    use std::collections::{HashMap, HashSet};

    /// Serialize a `HashMap` in ascending key order so wire bytes are deterministic.
    pub(crate) fn serialize_map<S, K, V, H>(
        map: &HashMap<K, V, H>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Ord + Serialize,
        V: Serialize,
    {
        let mut entries: Vec<(&K, &V)> = map.iter().collect();
        entries.sort_unstable_by_key(|(a, _)| *a);
        let mut ser_map = serializer.serialize_map(Some(entries.len()))?;
        for (k, v) in entries {
            ser_map.serialize_entry(k, v)?;
        }
        ser_map.end()
    }

    /// Serialize a `HashSet` in ascending element order so wire bytes are deterministic.
    pub(crate) fn serialize_set<S, T, H>(
        set: &HashSet<T, H>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Ord + Serialize,
    {
        let mut items: Vec<&T> = set.iter().collect();
        items.sort_unstable();
        let mut ser_seq = serializer.serialize_seq(Some(items.len()))?;
        for item in items {
            ser_seq.serialize_element(item)?;
        }
        ser_seq.end()
    }

    struct OrderedSlice<'a, T>(&'a [&'a T]);

    impl<T: Serialize> Serialize for OrderedSlice<'_, T> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut ser_seq = serializer.serialize_seq(Some(self.0.len()))?;
            for item in self.0 {
                ser_seq.serialize_element(item)?;
            }
            ser_seq.end()
        }
    }

    /// Serialize a `HashMap<K, HashSet<V>>` with sorted outer keys and sorted inner sets.
    pub(crate) fn serialize_map_of_sets<S, K, V, H1, H2>(
        map: &HashMap<K, HashSet<V, H2>, H1>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Ord + Serialize,
        V: Ord + Serialize,
    {
        let mut entries: Vec<(&K, Vec<&V>)> = map
            .iter()
            .map(|(k, vs)| {
                let mut sorted: Vec<&V> = vs.iter().collect();
                sorted.sort_unstable();
                (k, sorted)
            })
            .collect();
        entries.sort_unstable_by_key(|(a, _)| *a);
        let mut ser_map = serializer.serialize_map(Some(entries.len()))?;
        for (k, sorted_vs) in &entries {
            ser_map.serialize_entry(k, &OrderedSlice(sorted_vs))?;
        }
        ser_map.end()
    }
}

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
    #[serde(serialize_with = "ordered_serde::serialize_map")]
    pub relations: HashMap<ObjectId, RelationState>,
    pub foreign_keys: Vec<ForeignKeyCache>,
    pub indexes: Vec<IndexCache>,
    pub constraints: Vec<ConstraintState>,
    pub constraint_keys: Vec<ConstraintKeyCache>,
    pub constraint_dependencies: Vec<ConstraintDependencyCache>,
    pub generated_column_dependencies: Vec<GeneratedColumnDependencyCache>,
    pub default_sequence_dependencies: Vec<DefaultSequenceDependencyCache>,
    pub triggers: Vec<TriggerCache>,
    #[serde(serialize_with = "ordered_serde::serialize_map")]
    pub functions: HashMap<ObjectId, FunctionState>,
    #[serde(serialize_with = "ordered_serde::serialize_map")]
    pub types: HashMap<ObjectId, TypeState>,
    #[serde(serialize_with = "ordered_serde::serialize_map")]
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
    #[serde(serialize_with = "ordered_serde::serialize_map")]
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
    #[serde(serialize_with = "ordered_serde::serialize_map")]
    pub sequences: HashMap<ObjectId, SequenceState>,
    /// PostgreSQL extensions, keyed by extension name. Extensions are
    /// database-global, unlike every schema-scoped catalog family.
    #[serde(serialize_with = "ordered_serde::serialize_map")]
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
    #[serde(serialize_with = "ordered_serde::serialize_map")]
    pub publications: HashMap<String, PublicationState>,
    #[serde(serialize_with = "ordered_serde::serialize_map")]
    pub subscriptions: HashMap<String, SubscriptionState>,
    pub routine_dependencies: Vec<RoutineDependencyCache>,
    pub routine_dependencies_complete: bool,
    pub statistics_routines: std::collections::BTreeMap<ObjectId, Vec<ObjectId>>,
    pub trigger_timing_events: std::collections::BTreeMap<ObjectId, u8>,
    pub database_default_tablespace: Option<String>,
    pub publication_rel_columns: std::collections::BTreeMap<(String, ObjectId), BTreeSet<String>>,
    pub logical_replication_slots: Vec<LogicalReplicationSlotCache>,
    pub subscription_relations: std::collections::BTreeMap<String, Vec<SubscriptionRelCache>>,
    pub server_timezone_is_utc: Option<bool>,
    pub capability_bits: u64,
    /// Cluster access methods from `pg_am`. `None` when unsynchronized.
    pub access_methods: Option<std::collections::BTreeMap<String, AccessMethodCache>>,
    /// Cluster tablespaces from `pg_tablespace`. `None` when unsynchronized.
    pub tablespaces: Option<std::collections::BTreeMap<String, TablespaceCache>>,
    /// Database event triggers from `pg_event_trigger`. `None` when unsynchronized.
    pub event_triggers: Option<std::collections::BTreeMap<String, EventTriggerCache>>,
    /// Default privileges from `pg_default_acl`. `None` when unsynchronized.
    pub default_acls: Option<Vec<DefaultAclCache>>,
    /// Non-table explicit privileges from `pg_namespace`, `pg_proc`, `pg_type`, and sequences.
    pub schema_privileges:
        std::collections::BTreeMap<String, crate::_internal::model::relation::PrivilegeMatrix>,
    pub function_privileges:
        std::collections::BTreeMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub type_privileges:
        std::collections::BTreeMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    pub sequence_privileges:
        std::collections::BTreeMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix>,
    /// Foreign-data wrappers from `pg_foreign_data_wrapper`. `None` when unsynchronized.
    pub foreign_data_wrappers: Option<std::collections::BTreeMap<String, ForeignDataWrapperCache>>,
    /// Foreign servers from `pg_foreign_server`. `None` when unsynchronized.
    pub foreign_servers: Option<std::collections::BTreeMap<String, ForeignServerCache>>,
    /// User mappings `(role_or_PUBLIC, server_name)` from `pg_user_mapping` (never stores `umoptions` secrets).
    pub user_mappings: Option<std::collections::BTreeSet<(String, String)>>,
    /// Procedural languages from `pg_language`. `None` when unsynchronized.
    pub languages: Option<std::collections::BTreeMap<String, LanguageCache>>,
    /// Language transforms from `pg_transform`. `None` when unsynchronized.
    pub transforms: Option<std::collections::BTreeMap<(ObjectId, String), TransformCache>>,
    /// User-defined operators from `pg_operator`. `None` when unsynchronized.
    pub operators: Option<std::collections::BTreeMap<OperatorKey, OperatorCache>>,
    /// Operator families from `pg_opfamily`. `None` when unsynchronized.
    pub opfamilies: Option<std::collections::BTreeMap<(String, String, String), OpfamilyCache>>,
    /// Encoding conversions from `pg_conversion`. `None` when unsynchronized.
    pub conversions: Option<std::collections::BTreeMap<ObjectId, ConversionCache>>,
    /// Text search parsers from `pg_ts_parser`. `None` when unsynchronized.
    pub ts_parsers: Option<std::collections::BTreeMap<ObjectId, TsParserCache>>,
    /// Text search templates from `pg_ts_template`. `None` when unsynchronized.
    pub ts_templates: Option<std::collections::BTreeMap<ObjectId, TsTemplateCache>>,
    /// Text search dictionaries from `pg_ts_dict`. `None` when unsynchronized.
    pub ts_dicts: Option<std::collections::BTreeMap<ObjectId, TsDictCache>>,
    /// Text search configurations from `pg_ts_config`. `None` when unsynchronized.
    pub ts_configs: Option<std::collections::BTreeMap<ObjectId, TsConfigCache>>,
    /// View-to-operator dependencies from `pg_depend`. `None` when unsynchronized.
    pub view_operator_deps: Option<std::collections::BTreeMap<ObjectId, Vec<OperatorKey>>>,
}

// Durable cache layout version.
//
// Any change to the fields of `DbCache` or `DbCacheVersioned` requires bumping
// this: bincode carries no field names, so bytes are laid out exactly as the
// current definitions describe. The header encodes the same number, and the
// magic must stay one digit wide or the fixed-size prefix read breaks.
pub(crate) const CACHE_FORMAT_VERSION: u32 = 15;

/// Current durable cache header. V15 extends V14 with PostgreSQL 19.0
/// catalog metadata (`pg_publication.puballsequences`, `pg_publication_rel.prexcept`,
/// `pg_subscription` PG 19 fields/server target, and `pg_foreign_data_wrapper.fdwconnection`).
pub(crate) const CACHE_MAGIC: &[u8] = b"SMCACHE15";
pub(crate) const MAX_CACHE_DECODE_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const MIN_POSTGRES_VERSION_NUM: u32 = 140_000;
pub(crate) const MAX_POSTGRES_VERSION_NUM: u32 = 199_999;

pub(crate) fn is_supported_postgres_version(version: u32) -> bool {
    (MIN_POSTGRES_VERSION_NUM..=MAX_POSTGRES_VERSION_NUM).contains(&version)
}

// The prefix read in `api.rs` consumes a fixed number of bytes, so the magic
// must stay the same width as the version grows. Two version digits fit.
const _: () = assert!(
    CACHE_MAGIC.len() == 9,
    "the cache magic must stay 9 bytes; a wider version needs a new prefix read"
);

pub(crate) const CAPABILITY_PUB_REL_COLUMNS: u64 = 1 << 0;
pub(crate) const CAPABILITY_LOGICAL_SLOTS: u64 = 1 << 1;
pub(crate) const CAPABILITY_SUB_RELS: u64 = 1 << 2;
pub(crate) const CAPABILITY_SERVER_TIMEZONE: u64 = 1 << 3;
pub(crate) const CAPABILITY_COLUMN_STATS: u64 = 1 << 4;
pub(crate) const CAPABILITY_ACCESS_METHODS: u64 = 1 << 5;
pub(crate) const CAPABILITY_TABLESPACES: u64 = 1 << 6;
pub(crate) const CAPABILITY_EVENT_TRIGGERS: u64 = 1 << 7;
pub(crate) const CAPABILITY_DEFAULT_ACLS: u64 = 1 << 8;
pub(crate) const CAPABILITY_NON_TABLE_PRIVILEGES: u64 = 1 << 9;
pub(crate) const CAPABILITY_FDW: u64 = 1 << 10;
pub(crate) const CAPABILITY_EXTENSIBILITY: u64 = 1 << 11;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum DbCacheVersioned {
    // Unit variants reserve the historic bincode discriminants. The reader
    // rejects non-current headers before decoding, so legacy layouts are not part
    // of the production model and cannot be converted accidentally.
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V12_1,
    V12_2,
    V12_3,
    V12_4,
    V12_5,
    V13,
    V14,
    V15(Box<DbCache>),
}

impl DbCacheVersioned {
    /// The variant this build writes. Naming it in one place keeps a format
    /// bump from silently leaving a writer or a fixture on a stale layout.
    pub(crate) fn current(cache: DbCache) -> Self {
        DbCacheVersioned::V15(Box::new(cache))
    }

    /// Returns the numeric schema-cache format version tag for this serialized payload.
    pub(crate) fn format_version(&self) -> u32 {
        match self {
            DbCacheVersioned::V1 => 1,
            DbCacheVersioned::V2 => 2,
            DbCacheVersioned::V3 => 3,
            DbCacheVersioned::V4 => 4,
            DbCacheVersioned::V5 => 5,
            DbCacheVersioned::V6 => 6,
            DbCacheVersioned::V7 => 7,
            DbCacheVersioned::V8 => 8,
            DbCacheVersioned::V9 => 9,
            DbCacheVersioned::V10 => 10,
            DbCacheVersioned::V11 => 11,
            DbCacheVersioned::V12
            | DbCacheVersioned::V12_1
            | DbCacheVersioned::V12_2
            | DbCacheVersioned::V12_3
            | DbCacheVersioned::V12_4
            | DbCacheVersioned::V12_5 => 12,
            DbCacheVersioned::V13 => 13,
            DbCacheVersioned::V14 => 14,
            DbCacheVersioned::V15(_) => 15,
        }
    }

    pub(crate) fn minor_version(&self) -> u32 {
        match self {
            DbCacheVersioned::V12_1 => 1,
            DbCacheVersioned::V12_2 => 2,
            DbCacheVersioned::V12_3 => 3,
            DbCacheVersioned::V12_4 => 4,
            DbCacheVersioned::V12_5 => 5,
            _ => 0,
        }
    }

    /// Validates and unwraps the current cache payload into a [`ValidatedDbCache`],
    /// or rejects retired cache versions.
    pub(crate) fn into_validated_cache(self) -> Result<ValidatedDbCache, String> {
        match self {
            DbCacheVersioned::V1
            | DbCacheVersioned::V2
            | DbCacheVersioned::V3
            | DbCacheVersioned::V4
            | DbCacheVersioned::V5
            | DbCacheVersioned::V6
            | DbCacheVersioned::V7
            | DbCacheVersioned::V8
            | DbCacheVersioned::V9
            | DbCacheVersioned::V10
            | DbCacheVersioned::V11
            | DbCacheVersioned::V12
            | DbCacheVersioned::V12_1
            | DbCacheVersioned::V12_2
            | DbCacheVersioned::V12_3
            | DbCacheVersioned::V12_4
            | DbCacheVersioned::V12_5
            | DbCacheVersioned::V13
            | DbCacheVersioned::V14 => Err(
                "This cache format is unsupported. Run `safe-migrate sync` to rebuild it."
                    .to_string(),
            ),
            DbCacheVersioned::V15(c) => ValidatedDbCache::try_new(*c),
        }
    }

    /// Validates and unwraps the current cache payload or rejects retired cache versions.
    #[cfg(test)]
    pub(crate) fn into_cache(self) -> Result<DbCache, String> {
        self.into_validated_cache()
            .map(ValidatedDbCache::into_inner)
    }
}

/// A [`DbCache`] that has already passed [`DbCache::validate_semantics`].
///
/// Carrying the validation invariant in the type system lets sync writers and
/// state hydration skip redundant full-catalog re-validation.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedDbCache(DbCache);

impl ValidatedDbCache {
    pub(crate) fn try_new(cache: DbCache) -> Result<Self, String> {
        cache.validate_semantics()?;
        Ok(Self(cache))
    }

    pub(crate) fn into_inner(self) -> DbCache {
        self.0
    }

    pub(crate) fn as_cache(&self) -> &DbCache {
        &self.0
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
            access_methods: None,
            tablespaces: None,
            event_triggers: None,
            default_acls: None,
            schema_privileges: std::collections::BTreeMap::new(),
            function_privileges: std::collections::BTreeMap::new(),
            type_privileges: std::collections::BTreeMap::new(),
            sequence_privileges: std::collections::BTreeMap::new(),
            foreign_data_wrappers: None,
            foreign_servers: None,
            user_mappings: None,
            languages: None,
            transforms: None,
            operators: None,
            opfamilies: None,
            conversions: None,
            ts_parsers: None,
            ts_templates: None,
            ts_dicts: None,
            ts_configs: None,
            view_operator_deps: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_baseline(&mut self, id: ObjectId, state: RelationState) {
        self.relations.insert(id, state);
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn baseline_relations(&self) -> impl Iterator<Item = (&ObjectId, &RelationState)> {
        self.relations.iter()
    }
}
