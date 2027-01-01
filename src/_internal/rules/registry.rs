//! Rule registry (`all_rules`) and rule metadata catalogue (`rules()` / `rule()`).

use crate::_internal::report::violations::ViolationTier;
use crate::_internal::rules::Rule;
use crate::_internal::rules::conflict::ConflictRule;
use crate::_internal::rules::constraints::{
    BanDeferrableFkRule, BlockingConstraintRule, FkRestrictSqlstateChangeRule, MissingFkIndexRule,
    NullsNotDistinctNullableRule, RequireExplicitFkOnDeleteRule, RequirePrimaryKeyRule,
};
use crate::_internal::rules::destructive::{
    BanAlterExtensionRule, BanDropExtensionRule, CascadingDropRule, CreateTableAsSelectRule,
    DisableAutovacuumRule, DropDatabaseRule, DropGeneratedExpressionRule, DropSchemaCascadeRule,
    GeneralCascadeRule, ReversibilityRule, SizeAwareAddColumnRule, TypeChangeRewriteRule,
};
use crate::_internal::rules::dml::{
    CascadingDeleteBlastRadiusRule, DmlAfterAccessExclusiveLockRule, QuadraticOffsetBackfillRule,
    SleepWhileHoldingLockRule, UnboundedDmlRule, UnindexedDmlScanRule, UnindexedFkCascadeScanRule,
};
use crate::_internal::rules::drift::DriftDetectionRule;
use crate::_internal::rules::expressions::{
    BanSetDefaultRule, ImplicitLibcCollationRule, VolatileCheckConstraintRule, VolatileDefaultRule,
};
use crate::_internal::rules::functions::{BrokenComputeRule, FunctionVolatilityRule};
use crate::_internal::rules::idempotency::IdempotencyRule;
use crate::_internal::rules::indexes::{
    BtreeIndexRowSizeRule, ConcurrentIndexRule, IndexBlocksHotUpdatesRule,
    InvalidIndexIfNotExistsRule, PgvectorHnswParamsRule, PreferJsonbPathOpsRule,
    RedundantIndexPrefixRule, RequireBtreeGistExtensionRule, RequireConcurrentReindexRule,
    RequireExplicitIndexNameRule,
};
use crate::_internal::rules::locks::{
    CompoundAlterMixedLocksRule, LockRiskRule, UnmergedTableRewriteRule,
};
use crate::_internal::rules::opaque::{DynamicExecuteConcatenationRule, OpaqueDynamicSqlRule};
use crate::_internal::rules::partitions::{PartitionLockRule, PartitionStrategyMismatchRule};
use crate::_internal::rules::policies::{RestrictivePolicyRule, RlsDefaultDenyRule};
use crate::_internal::rules::replication::{
    BanReplicaIdentityDowngradeRule, ConcurrentSubscriptionInTransactionRule,
    FailoverSlotWalRetentionRule, PublicationMissingReplicaIdentityRule,
    PublicationRowFilterEvictionRule, ReplicaIdentityColumnMismatchRule,
    ReplicatedTableBreakingDdlRule, SubscriptionUncoordinatedTeardownRule,
    UnboundedReplicaIdentityFullRule, UnreplicatedSequenceWarningRule,
};
use crate::_internal::rules::security::{OverbroadGrantRule, SecurityDefinerWithoutSearchPathRule};
use crate::_internal::rules::timeouts::{
    RequireIdleInTransactionTimeoutRule, RequireLockTimeoutRule, RequireStatementTimeoutRule,
    RequireTransactionTimeoutRule,
};
use crate::_internal::rules::transactions::{
    AlterTypeAddValueRule, BanAddEnumValueRule, ConcurrentInsideTransactionRule, LockTableRule,
    MultiTableDdlInTransactionRule, VacuumFullRule,
};
use crate::_internal::rules::triggers::{CreateTriggerOnHotTableRule, DisableTriggerRule};
use crate::_internal::rules::views::{
    AlterViewSecurityInvokerRule, CreateMaterializedViewWithDataRule, MaterializedViewRefreshRule,
};

/// Stable user-facing metadata and construction for one primary rule.
///
/// Keep this registry in evaluation order. Discovery, configuration validation,
/// documentation checks, and engine construction all read it. Auxiliary
/// findings emitted by a primary rule are not entries.
pub(crate) struct RuleDescriptor {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub impact: &'static str,
    pub default_enabled: bool,
    pub supported_configuration_fields: &'static [RuleConfigurationField],
    factory: fn() -> Box<dyn Rule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleConfigurationField {
    Disabled,
    Tier1ThresholdRows,
    Tier2ThresholdRows,
}

const DISABLED_ONLY: &[RuleConfigurationField] = &[RuleConfigurationField::Disabled];
const WITH_TIER1_THRESHOLD: &[RuleConfigurationField] = &[
    RuleConfigurationField::Disabled,
    RuleConfigurationField::Tier1ThresholdRows,
];
const WITH_ROW_THRESHOLDS: &[RuleConfigurationField] = &[
    RuleConfigurationField::Disabled,
    RuleConfigurationField::Tier1ThresholdRows,
    RuleConfigurationField::Tier2ThresholdRows,
];

impl RuleDescriptor {
    pub(crate) fn build(&self) -> Box<dyn Rule> {
        (self.factory)()
    }

    pub(crate) fn default_tier(&self) -> ViolationTier {
        self.build().default_tier()
    }

    pub(crate) fn recipe(&self) -> &'static str {
        self.build().recipe()
    }

    pub(crate) fn supports(&self, field: RuleConfigurationField) -> bool {
        self.supported_configuration_fields.contains(&field)
    }
}

macro_rules! descriptor {
    ($id:literal, $title:literal, $summary:literal, $impact:literal, $rule:expr) => {
        descriptor!($id, $title, $summary, $impact, $rule, DISABLED_ONLY)
    };
    ($id:literal, $title:literal, $summary:literal, $impact:literal, $rule:expr, $fields:expr) => {
        RuleDescriptor {
            id: $id,
            title: $title,
            summary: $summary,
            impact: $impact,
            default_enabled: true,
            supported_configuration_fields: $fields,
            factory: || Box::new($rule),
        }
    };
}

macro_rules! opt_in_descriptor {
    ($id:literal, $title:literal, $summary:literal, $impact:literal, $rule:expr) => {
        opt_in_descriptor!($id, $title, $summary, $impact, $rule, DISABLED_ONLY)
    };
    ($id:literal, $title:literal, $summary:literal, $impact:literal, $rule:expr, $fields:expr) => {
        RuleDescriptor {
            id: $id,
            title: $title,
            summary: $summary,
            impact: $impact,
            default_enabled: false,
            supported_configuration_fields: $fields,
            factory: || Box::new($rule),
        }
    };
}

// Marker rules are currently zero-sized; their constructors are kept in this
// registry so future initialized rules can supply a dedicated factory.
pub(crate) static PRIMARY_RULES: &[RuleDescriptor] = &[
    descriptor!(
        "irreversible-migration",
        "Irreversible migration",
        "Flags DROP, TRUNCATE, and breaking renames that destroy data or break live queries.",
        "data loss",
        ReversibilityRule,
        WITH_TIER1_THRESHOLD
    ),
    descriptor!(
        "table-lock",
        "Strong table lock",
        "Flags explicit LOCK TABLE statements that block concurrent reads or writes.",
        "availability",
        LockTableRule
    ),
    descriptor!(
        "drop-database",
        "Drop database",
        "Flags DROP DATABASE statements that wipe an entire database.",
        "data loss",
        DropDatabaseRule
    ),
    descriptor!(
        "drop-schema-cascade",
        "Drop schema with cascade",
        "Flags DROP SCHEMA ... CASCADE statements that recursively delete every object in a schema.",
        "data loss",
        DropSchemaCascadeRule
    ),
    descriptor!(
        "destructive-general-cascade",
        "Destructive cascade",
        "Flags CASCADE on non-table drops (views, functions, types, constraints) that automatically delete dependents with only a NOTICE.",
        "data loss",
        GeneralCascadeRule
    ),
    descriptor!(
        "destructive-cascade",
        "Drop table with cascade",
        "Flags DROP TABLE ... CASCADE statements that automatically strip dependent views and foreign keys with only a NOTICE.",
        "data loss",
        CascadingDropRule
    ),
    descriptor!(
        "create-table-as-select",
        "Create table as select",
        "Flags CREATE TABLE AS SELECT statements that copy large datasets in one blocking transaction.",
        "performance",
        CreateTableAsSelectRule
    ),
    descriptor!(
        "size-aware-add-column",
        "Add column on a large table",
        "Flags ADD COLUMN with volatile defaults or rewrite-triggering options on large tables.",
        "rewrite",
        SizeAwareAddColumnRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "type-change-rewrite",
        "Type change rewrite",
        "Flags non-binary-coercible column type changes and access-method rewrites under ACCESS EXCLUSIVE.",
        "rewrite",
        TypeChangeRewriteRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "blocking-constraint",
        "Blocking constraint",
        "Flags ADD CONSTRAINT and SET NOT NULL operations that scan tables or build indexes under blocking locks.",
        "locking",
        BlockingConstraintRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "require-concurrent-index",
        "Require concurrent index",
        "Flags CREATE INDEX and DROP INDEX without CONCURRENTLY on existing tables.",
        "locking",
        ConcurrentIndexRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "require-concurrent-reindex",
        "Require concurrent reindex",
        "Flags REINDEX TABLE and REINDEX INDEX without CONCURRENTLY on existing tables.",
        "locking",
        RequireConcurrentReindexRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "require-lock-timeout",
        "Require lock timeout",
        "Flags statements that acquire blocking locks without an effective lock_timeout.",
        "locking",
        RequireLockTimeoutRule
    ),
    descriptor!(
        "require-statement-timeout",
        "Require statement timeout",
        "Flags potentially slow statements without an effective statement timeout.",
        "operability",
        RequireStatementTimeoutRule
    ),
    descriptor!(
        "blocking-mat-view-refresh",
        "Blocking materialized-view refresh",
        "Flags REFRESH MATERIALIZED VIEW without CONCURRENTLY, which blocks all readers under ACCESS EXCLUSIVE.",
        "locking",
        MaterializedViewRefreshRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "blocking-partition-mutation",
        "Blocking partition mutation",
        "Flags non-concurrent DETACH PARTITION and unvalidated ATTACH PARTITION locks on large tables.",
        "locking",
        PartitionLockRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "multi-table-ddl-in-transaction",
        "Multi-table DDL in transaction",
        "Flags transactions that acquire strong DDL locks on multiple existing tables, increasing deadlock risk.",
        "availability",
        MultiTableDdlInTransactionRule
    ),
    descriptor!(
        "compound-alter-mixed-locks",
        "Compound ALTER TABLE mixed lock escalation",
        "Flags compound ALTER TABLE statements that combine ACCESS EXCLUSIVE subcommands with weaker-lock subcommands.",
        "availability",
        CompoundAlterMixedLocksRule
    ),
    descriptor!(
        "unmerged-table-rewrite",
        "Unmerged consecutive table rewrites",
        "Flags separate ALTER TABLE statements that rewrite the same existing table multiple times in one migration.",
        "availability",
        UnmergedTableRewriteRule
    ),
    descriptor!(
        "lock-risk",
        "Lock risk",
        "Flags the lock mode and targets of DDL independent of table size.",
        "locking",
        LockRiskRule
    ),
    descriptor!(
        "partition-strategy-mismatch",
        "Partition strategy mismatch",
        "Flags ATTACH PARTITION FOR VALUES clauses that do not match the parent table's partition strategy.",
        "correctness",
        PartitionStrategyMismatchRule
    ),
    descriptor!(
        "restrictive-policy",
        "Restrictive policy",
        "Flags AS RESTRICTIVE row-level security policies that narrow row visibility for all matching roles.",
        "access control",
        RestrictivePolicyRule
    ),
    descriptor!(
        "disable-trigger",
        "Disable trigger",
        "Flags ALTER TABLE ... DISABLE TRIGGER statements that bypass business logic or constraint checks.",
        "correctness",
        DisableTriggerRule
    ),
    descriptor!(
        "broken-compute",
        "Broken compute dependency",
        "Flags function drops blocked by trigger dependencies.",
        "correctness",
        BrokenComputeRule
    ),
    descriptor!(
        "function-volatility-change",
        "Function volatility change",
        "Flags changing a function's volatility (IMMUTABLE/STABLE/VOLATILE), risking index corruption.",
        "query planning",
        FunctionVolatilityRule
    ),
    descriptor!(
        "missing-idempotency",
        "Missing idempotency",
        "Flags DDL statements missing IF EXISTS or IF NOT EXISTS guards that fail on re-runs.",
        "operability",
        IdempotencyRule
    ),
    descriptor!(
        "concurrent-in-transaction",
        "Concurrent index in transaction",
        "Flags CONCURRENTLY index, reindex, or partition commands inside a transaction block (SQLSTATE 25001).",
        "correctness",
        ConcurrentInsideTransactionRule
    ),
    descriptor!(
        "alter-type-add-value-txn",
        "Enum value in transaction",
        "Flags enum additions whose new value is unavailable until commit.",
        "correctness",
        AlterTypeAddValueRule
    ),
    descriptor!(
        "vacuum-full",
        "Vacuum full",
        "Flags VACUUM FULL statements that rewrite the entire table under ACCESS EXCLUSIVE.",
        "locking",
        VacuumFullRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "opaque-dynamic-sql",
        "Opaque dynamic SQL",
        "Flags DO blocks and dynamic EXECUTE SQL whose locks and schema changes cannot be statically modeled.",
        "confidence",
        OpaqueDynamicSqlRule
    ),
    descriptor!(
        "volatile-default",
        "Volatile default",
        "Flags VOLATILE default expressions (like random() or gen_random_uuid()) that force table rewrites on ADD COLUMN.",
        "correctness",
        VolatileDefaultRule
    ),
    descriptor!(
        "overbroad-grant",
        "Overbroad grant",
        "Flags GRANT ALL or write privileges granted to PUBLIC.",
        "access control",
        OverbroadGrantRule
    ),
    descriptor!(
        "security-definer-without-search-path",
        "SECURITY DEFINER without search_path",
        "Flags SECURITY DEFINER functions and procedures that do not explicitly pin SET search_path.",
        "access control",
        SecurityDefinerWithoutSearchPathRule
    ),
    descriptor!(
        "schema-drift",
        "Schema drift",
        "Flags statements referencing tables, columns, or objects missing from the synced production baseline.",
        "correctness",
        DriftDetectionRule
    ),
    descriptor!(
        "unbounded-dml",
        "Unbounded DML",
        "Flags unbounded UPDATE, DELETE, and INSERT ... SELECT statements without a WHERE clause.",
        "locking",
        UnboundedDmlRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "unindexed-dml-scan",
        "Unindexed DML scan",
        "Flags UPDATE, DELETE, and MERGE predicates that force sequential scans on large tables.",
        "locking",
        UnindexedDmlScanRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "unindexed-fk-cascade-scan",
        "Unindexed foreign-key cascade scan",
        "Flags parent DELETE and key UPDATE operations that scan unindexed foreign-key columns on large child tables.",
        "locking",
        UnindexedFkCascadeScanRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "cascading-delete-blast-radius",
        "Cascading delete blast radius",
        "Flags DELETE statements that cascade via ON DELETE CASCADE across large child tables.",
        "data loss",
        CascadingDeleteBlastRadiusRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "dml-after-access-exclusive-lock",
        "DML in strong-lock DDL transaction",
        "Flags bulk DML executed in the same transaction as strong-lock DDL on a large table.",
        "locking",
        DmlAfterAccessExclusiveLockRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "sleep-while-holding-lock",
        "Sleep while holding transaction lock",
        "Flags pg_sleep()/pg_sleep_for()/pg_sleep_until() called inside a transaction holding table or row locks.",
        "locking",
        SleepWhileHoldingLockRule
    ),
    descriptor!(
        "publication-missing-replica-identity",
        "Publication missing replica identity",
        "Flags UPDATE/DELETE/MERGE on a published table with no usable replica identity.",
        "availability",
        PublicationMissingReplicaIdentityRule
    ),
    descriptor!(
        "ban-replica-identity-downgrade",
        "Replica identity downgrade",
        "Flags DDL that removes or downgrades replica identity on a published table.",
        "availability",
        BanReplicaIdentityDowngradeRule
    ),
    descriptor!(
        "replicated-table-breaking-ddl",
        "Breaking DDL on replicated table",
        "Flags DDL on published tables that can break logical replication subscribers.",
        "availability",
        ReplicatedTableBreakingDdlRule
    ),
    descriptor!(
        "publication-row-filter-eviction",
        "Publication row filter or column list eviction",
        "Flags DROP COLUMN on a column referenced by a publication row filter or column list.",
        "availability",
        PublicationRowFilterEvictionRule
    ),
    descriptor!(
        "replica-identity-column-mismatch",
        "Replica identity column mismatch",
        "Flags publications whose column list or row filter mismatches the table's replica identity.",
        "availability",
        ReplicaIdentityColumnMismatchRule
    ),
    descriptor!(
        "unbounded-replica-identity-full",
        "Unbounded REPLICA IDENTITY FULL",
        "Flags REPLICA IDENTITY FULL on large tables due to WAL amplification and subscriber scans.",
        "performance",
        UnboundedReplicaIdentityFullRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "concurrent-subscription-in-transaction",
        "Subscription operation inside transaction",
        "Flags subscription slot/refresh/failover operations inside a transaction block.",
        "availability",
        ConcurrentSubscriptionInTransactionRule
    ),
    descriptor!(
        "subscription-uncoordinated-teardown",
        "Uncoordinated publication drop",
        "Flags DROP PUBLICATION when active logical replication slots or subscriptions exist.",
        "availability",
        SubscriptionUncoordinatedTeardownRule
    ),
    descriptor!(
        "unreplicated-sequence-warning",
        "Unreplicated sequence on published table",
        "Warns that SERIAL/IDENTITY sequences on published tables are not replicated (< PG 19).",
        "data loss",
        UnreplicatedSequenceWarningRule
    ),
    descriptor!(
        "invalid-index-if-not-exists",
        "Invalid index masked by IF NOT EXISTS",
        "Flags CREATE INDEX IF NOT EXISTS targeting an existing INVALID index.",
        "correctness",
        InvalidIndexIfNotExistsRule
    ),
    descriptor!(
        "missing-fk-index",
        "Foreign key without covering index",
        "Flags foreign key constraints whose child columns lack a matching leading-column index.",
        "locking",
        MissingFkIndexRule
    ),
    descriptor!(
        "drop-generated-expression",
        "Drop generated column expression",
        "Flags ALTER COLUMN ... DROP EXPRESSION, which permanently converts a generated column to a regular column.",
        "correctness",
        DropGeneratedExpressionRule
    ),
    descriptor!(
        "nulls-not-distinct-nullable",
        "NULLS NOT DISTINCT on nullable column",
        "Flags UNIQUE NULLS NOT DISTINCT indexes or constraints on nullable columns.",
        "correctness",
        NullsNotDistinctNullableRule
    ),
    descriptor!(
        "volatile-check-constraint",
        "Non-immutable function in CHECK constraint",
        "Flags CHECK constraints calling STABLE or VOLATILE functions (such as now() or random()).",
        "correctness",
        VolatileCheckConstraintRule
    ),
    descriptor!(
        "fk-restrict-sqlstate-change",
        "Foreign key RESTRICT SQLSTATE change",
        "Notes that PostgreSQL 18+ reports SQLSTATE 23001 instead of 23503 for RESTRICT foreign key violations.",
        "compatibility",
        FkRestrictSqlstateChangeRule
    ),
    opt_in_descriptor!(
        "require-idle-in-transaction-timeout",
        "Require idle-in-transaction timeout",
        "Flags DDL statements executed without an effective idle_in_transaction_session_timeout.",
        "operability",
        RequireIdleInTransactionTimeoutRule
    ),
    opt_in_descriptor!(
        "require-transaction-timeout",
        "Require transaction timeout",
        "Flags DDL statements executed without an effective transaction_timeout on PostgreSQL 17+.",
        "operability",
        RequireTransactionTimeoutRule
    ),
    opt_in_descriptor!(
        "require-explicit-index-name",
        "Require explicit index name",
        "Flags CREATE INDEX statements that omit an explicit index name.",
        "operability",
        RequireExplicitIndexNameRule
    ),
    opt_in_descriptor!(
        "prefer-jsonb-path-ops",
        "Prefer jsonb_path_ops for JSONB GIN indexes",
        "Suggests jsonb_path_ops on GIN indexes over jsonb columns when containment queries are primary.",
        "performance",
        PreferJsonbPathOpsRule
    ),
    opt_in_descriptor!(
        "btree-index-row-size",
        "B-tree index on wide column",
        "Flags B-tree indexes on unbounded text, bytea, or jsonb columns that risk exceeding the tuple size limit.",
        "correctness",
        BtreeIndexRowSizeRule
    ),
    opt_in_descriptor!(
        "index-blocks-hot-updates",
        "Index prevents HOT updates",
        "Notes that indexing a column prevents Heap-Only Tuple (HOT) updates whenever that column is modified.",
        "performance",
        IndexBlocksHotUpdatesRule
    ),
    opt_in_descriptor!(
        "redundant-index-prefix",
        "Redundant index prefix",
        "Flags new B-tree indexes whose leading key columns are already covered by an existing index.",
        "performance",
        RedundantIndexPrefixRule
    ),
    opt_in_descriptor!(
        "pgvector-hnsw-params",
        "pgvector HNSW/IVFFlat index without explicit parameters",
        "Flags pgvector HNSW (m, ef_construction) or IVFFlat (lists) indexes created without explicit parameters.",
        "performance",
        PgvectorHnswParamsRule
    ),
    opt_in_descriptor!(
        "require-btree-gist-extension",
        "GiST index or exclusion constraint without btree_gist",
        "Flags GiST indexes and EXCLUDE USING gist constraints on scalar columns when btree_gist is not installed.",
        "correctness",
        RequireBtreeGistExtensionRule
    ),
    opt_in_descriptor!(
        "require-explicit-fk-on-delete",
        "Require explicit ON DELETE action",
        "Flags foreign keys that omit an explicit ON DELETE action.",
        "correctness",
        RequireExplicitFkOnDeleteRule
    ),
    opt_in_descriptor!(
        "ban-deferrable-fk",
        "Ban deferrable foreign keys",
        "Flags DEFERRABLE foreign key constraints that defer validation until commit.",
        "performance",
        BanDeferrableFkRule
    ),
    descriptor!(
        "rls-default-deny",
        "RLS default-deny lockout",
        "Flags ENABLE or FORCE ROW LEVEL SECURITY committed without any permissive policies.",
        "access control",
        RlsDefaultDenyRule
    ),
    opt_in_descriptor!(
        "ban-set-default",
        "Ban SET DEFAULT on baseline columns",
        "Flags ALTER TABLE ... SET DEFAULT changes on existing columns that alter omitted values for N-1 writers.",
        "compatibility",
        BanSetDefaultRule
    ),
    opt_in_descriptor!(
        "ban-add-enum-value",
        "Ban ALTER TYPE ... ADD VALUE",
        "Flags enum value additions that cannot be removed and can break strict N-1 decoders.",
        "compatibility",
        BanAddEnumValueRule
    ),
    descriptor!(
        "create-materialized-view-with-data",
        "CREATE MATERIALIZED VIEW WITH DATA",
        "Flags materialized views populated inline during a migration instead of WITH NO DATA.",
        "availability",
        CreateMaterializedViewWithDataRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "alter-view-security-invoker",
        "ALTER VIEW security_invoker change",
        "Flags setting or resetting security_invoker on existing views.",
        "access control",
        AlterViewSecurityInvokerRule
    ),
    descriptor!(
        "quadratic-offset-backfill",
        "Quadratic LIMIT/OFFSET backfill",
        "Flags DML statements using non-zero OFFSET clauses that degrade quadratically on large tables.",
        "performance",
        QuadraticOffsetBackfillRule
    ),
    descriptor!(
        "create-trigger-on-hot-table",
        "CREATE TRIGGER on baseline table",
        "Flags adding triggers to existing tables that acquire SHARE ROW EXCLUSIVE and add per-row overhead.",
        "availability",
        CreateTriggerOnHotTableRule,
        WITH_ROW_THRESHOLDS
    ),
    descriptor!(
        "disable-autovacuum",
        "Disable autovacuum",
        "Flags setting autovacuum_enabled = false on tables or materialized views, risking table bloat and XID wraparound.",
        "availability",
        DisableAutovacuumRule,
        WITH_TIER1_THRESHOLD
    ),
    opt_in_descriptor!(
        "require-primary-key",
        "Require PRIMARY KEY on permanent tables",
        "Flags CREATE TABLE statements without an explicit or inherited PRIMARY KEY.",
        "schema design",
        RequirePrimaryKeyRule
    ),
    opt_in_descriptor!(
        "failover-slot-wal-retention",
        "Failover slot WAL retention risk",
        "Flags enabling failover = true on logical replication subscriptions that retain primary WAL for lagging standbys.",
        "replication",
        FailoverSlotWalRetentionRule
    ),
    opt_in_descriptor!(
        "implicit-libc-collation",
        "Implicit OS libc collation risk",
        "Flags CREATE DATABASE using libc locale provider and RANGE partitioning on text columns without explicit ICU or C/POSIX collation.",
        "compatibility",
        ImplicitLibcCollationRule
    ),
    opt_in_descriptor!(
        "dynamic-execute-concatenation",
        "Unsafe dynamic EXECUTE SQL concatenation",
        "Flags PL/pgSQL EXECUTE statements using unquoted || concatenation or format('%s', ...).",
        "security",
        DynamicExecuteConcatenationRule
    ),
    opt_in_descriptor!(
        "ban-drop-extension",
        "Ban DROP EXTENSION",
        "Flags DROP EXTENSION statements that remove shared database-wide extension objects.",
        "compatibility",
        BanDropExtensionRule
    ),
    opt_in_descriptor!(
        "ban-alter-extension",
        "Ban ALTER EXTENSION",
        "Flags ALTER EXTENSION statements that modify shared database-wide extension objects.",
        "compatibility",
        BanAlterExtensionRule
    ),
    descriptor!(
        "chain-conflict",
        "Migration chain conflict",
        "Flags statements that contradict schema state created or dropped earlier in the migration chain.",
        "correctness",
        ConflictRule
    ),
];

pub(crate) fn primary_rule_ids() -> impl Iterator<Item = &'static str> {
    PRIMARY_RULES.iter().map(|rule| rule.id)
}

pub(crate) fn find_primary_rule(id: &str) -> Option<&'static RuleDescriptor> {
    PRIMARY_RULES.iter().find(|rule| rule.id == id)
}

/// Returns whether a primary rule is enabled under `config`, honoring
/// `descriptor.default_enabled` when the user has not explicitly configured it.
pub(crate) fn is_rule_enabled(
    config: &crate::api::config::Config,
    descriptor: &RuleDescriptor,
) -> bool {
    if config.disabled_rules.contains(descriptor.id) {
        return false;
    }
    match config
        .rules
        .get(descriptor.id)
        .and_then(|rule| rule.disabled)
    {
        Some(disabled) => !disabled,
        None => descriptor.default_enabled,
    }
}

/// Returns whether the rule identified by `rule_id` is enabled under `config`.
pub(crate) fn is_rule_enabled_by_id(config: &crate::api::config::Config, rule_id: &str) -> bool {
    find_primary_rule(rule_id)
        .map(|descriptor| is_rule_enabled(config, descriptor))
        .unwrap_or_else(|| !config.is_rule_disabled(rule_id))
}

/// A finding a primary rule emits under its own id.
///
/// These are not independently configurable, so they are not primary entries,
/// but a report still has to name them: a consumer reads `rules` to label a
/// finding, and one of these ids would otherwise appear with no title at all.
pub(crate) struct SecondaryRule {
    pub id: &'static str,
    pub title: &'static str,
}

/// Every auxiliary id a primary rule can report, in evaluation order.
const SECONDARY_RULES: &[SecondaryRule] = &[
    SecondaryRule {
        id: "blocking-index-constraint",
        title: "Blocking index constraint",
    },
    SecondaryRule {
        id: "set-storage-lock",
        title: "Storage parameter lock",
    },
    SecondaryRule {
        id: "table-rewrite-access-method",
        title: "Table rewrite for access method",
    },
    SecondaryRule {
        id: "require-concurrent-drop-index",
        title: "Require concurrent drop index",
    },
    SecondaryRule {
        id: "inline-suppression-disabled",
        title: "Inline suppression disabled",
    },
    SecondaryRule {
        id: "backwards-incompatible-rename",
        title: "Backwards-incompatible rename",
    },
    SecondaryRule {
        id: "destructive-object-drop",
        title: "Destructive object or constraint drop",
    },
    SecondaryRule {
        id: "indexed-collation-rebuild",
        title: "Indexed collation rebuild",
    },
];

/// The user-facing title of any rule id a report may carry.
pub(crate) fn rule_title(id: &str) -> Option<&'static str> {
    find_primary_rule(id)
        .map(|descriptor| descriptor.title)
        .or_else(|| {
            SECONDARY_RULES
                .iter()
                .find(|rule| rule.id == id)
                .map(|rule| rule.title)
        })
}

#[cfg(test)]
pub(crate) const ALL_SECONDARY_RULES: &[SecondaryRule] = SECONDARY_RULES;

/// Validates global and per-rule thresholds; tier 1 must be at least tier 2,
/// and only supported fields may be set.
pub(crate) fn validate_rule_configuration(
    config: &crate::api::config::Config,
) -> Result<(), String> {
    if config.tier1_threshold_rows < config.tier2_threshold_rows {
        return Err(format!(
            "tier1_threshold_rows ({}) must be greater than or equal to tier2_threshold_rows ({})",
            config.tier1_threshold_rows, config.tier2_threshold_rows
        ));
    }

    let mut rule_ids: Vec<_> = config.rules.keys().map(String::as_str).collect();
    rule_ids.sort_unstable();
    for rule_id in rule_ids {
        let Some(descriptor) = find_primary_rule(rule_id) else {
            // Config::validate_rule_ids reports unknown IDs with the full list.
            continue;
        };
        let rule = &config.rules[rule_id];
        if rule.tier1_threshold_rows.is_some()
            && !descriptor.supports(RuleConfigurationField::Tier1ThresholdRows)
        {
            return Err(format!(
                "Rule '{rule_id}' does not support 'tier1_threshold_rows'"
            ));
        }
        if rule.tier2_threshold_rows.is_some()
            && !descriptor.supports(RuleConfigurationField::Tier2ThresholdRows)
        {
            return Err(format!(
                "Rule '{rule_id}' does not support 'tier2_threshold_rows'"
            ));
        }
        if descriptor.supports(RuleConfigurationField::Tier1ThresholdRows)
            && descriptor.supports(RuleConfigurationField::Tier2ThresholdRows)
        {
            let tier1 = config.rule_tier1_threshold(rule_id);
            let tier2 = config.rule_tier2_threshold(rule_id);
            if tier1 < tier2 {
                return Err(format!(
                    "Rule '{rule_id}' has tier1_threshold_rows ({tier1}) below tier2_threshold_rows ({tier2})"
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn build_primary_rules() -> Vec<Box<dyn Rule>> {
    PRIMARY_RULES.iter().map(RuleDescriptor::build).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn descriptors_have_unique_ids_matching_the_rules_they_construct() {
        let ids: HashSet<_> = PRIMARY_RULES
            .iter()
            .map(|descriptor| descriptor.id)
            .collect();
        assert_eq!(ids.len(), PRIMARY_RULES.len());
        for descriptor in PRIMARY_RULES {
            let rule = descriptor.build();
            assert_eq!(rule.id(), descriptor.id);
            assert_eq!(descriptor.default_tier(), rule.default_tier());
            assert_eq!(descriptor.recipe(), rule.recipe());
        }
    }

    #[test]
    fn descriptors_advertise_only_configuration_the_rules_consume() {
        let tier1_only: HashSet<_> = ["irreversible-migration", "disable-autovacuum"]
            .into_iter()
            .collect();
        let both_thresholds: HashSet<_> = [
            "size-aware-add-column",
            "type-change-rewrite",
            "blocking-constraint",
            "require-concurrent-index",
            "require-concurrent-reindex",
            "blocking-mat-view-refresh",
            "blocking-partition-mutation",
            "vacuum-full",
            "unbounded-dml",
            "unindexed-dml-scan",
            "unindexed-fk-cascade-scan",
            "cascading-delete-blast-radius",
            "dml-after-access-exclusive-lock",
            "unbounded-replica-identity-full",
            "create-materialized-view-with-data",
            "create-trigger-on-hot-table",
        ]
        .into_iter()
        .collect();

        for descriptor in PRIMARY_RULES {
            assert!(descriptor.supports(RuleConfigurationField::Disabled));
            assert_eq!(
                descriptor.supports(RuleConfigurationField::Tier1ThresholdRows),
                tier1_only.contains(descriptor.id) || both_thresholds.contains(descriptor.id),
                "unexpected Tier 1 threshold metadata for {}",
                descriptor.id
            );
            assert_eq!(
                descriptor.supports(RuleConfigurationField::Tier2ThresholdRows),
                both_thresholds.contains(descriptor.id),
                "unexpected Tier 2 threshold metadata for {}",
                descriptor.id
            );
        }
    }

    #[test]
    fn stateful_rules_declare_their_required_capabilities() {
        let expected: HashSet<_> = [
            "publication-missing-replica-identity",
            "ban-replica-identity-downgrade",
            "replicated-table-breaking-ddl",
            "publication-row-filter-eviction",
            "replica-identity-column-mismatch",
            "unbounded-replica-identity-full",
            "concurrent-subscription-in-transaction",
            "subscription-uncoordinated-teardown",
            "unreplicated-sequence-warning",
            "destructive-cascade",
            "size-aware-add-column",
            "type-change-rewrite",
            "blocking-constraint",
            "require-concurrent-index",
            "invalid-index-if-not-exists",
            "blocking-mat-view-refresh",
            "blocking-partition-mutation",
            "partition-strategy-mismatch",
            "function-volatility-change",
            "broken-compute",
            "concurrent-in-transaction",
            "alter-type-add-value-txn",
            "multi-table-ddl-in-transaction",
            "schema-drift",
            "unbounded-dml",
            "unindexed-dml-scan",
            "unindexed-fk-cascade-scan",
            "cascading-delete-blast-radius",
            "dml-after-access-exclusive-lock",
            "sleep-while-holding-lock",
            "rls-default-deny",
            "create-materialized-view-with-data",
            "create-trigger-on-hot-table",
            "disable-autovacuum",
        ]
        .into_iter()
        .collect();

        for descriptor in PRIMARY_RULES {
            let rule = descriptor.build();
            assert_eq!(
                !rule.required_capabilities().is_empty(),
                expected.contains(descriptor.id),
                "capability declaration mismatch for {}",
                descriptor.id
            );
        }
    }

    #[test]
    fn threshold_validation_requires_tier1_at_or_above_tier2() {
        let globally_reversed = crate::api::config::Config {
            tier1_threshold_rows: 9,
            tier2_threshold_rows: 10,
            ..crate::api::config::Config::default()
        };
        assert!(
            validate_rule_configuration(&globally_reversed)
                .unwrap_err()
                .contains("tier1_threshold_rows (9)")
        );

        let mut per_rule_reversed = crate::api::config::Config::default();
        per_rule_reversed.rules.insert(
            "blocking-constraint".into(),
            crate::api::config::RuleConfig {
                tier1_threshold_rows: Some(5),
                tier2_threshold_rows: Some(6),
                ..crate::api::config::RuleConfig::default()
            },
        );
        assert!(
            validate_rule_configuration(&per_rule_reversed)
                .unwrap_err()
                .contains("Rule 'blocking-constraint'")
        );
    }

    #[test]
    fn unsupported_per_rule_thresholds_are_rejected() {
        let mut config = crate::api::config::Config::default();
        config.rules.insert(
            "require-lock-timeout".to_string(),
            crate::api::config::RuleConfig {
                tier1_threshold_rows: Some(1),
                ..crate::api::config::RuleConfig::default()
            },
        );

        assert_eq!(
            validate_rule_configuration(&config).unwrap_err(),
            "Rule 'require-lock-timeout' does not support 'tier1_threshold_rows'"
        );
    }
}
