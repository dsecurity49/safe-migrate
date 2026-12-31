//! Index concurrency rules (`concurrent-index` and `require-concurrent-reindex`).
//!
//! Flags `CREATE INDEX`, `DROP INDEX`, and `REINDEX` operations on existing tables that omit `CONCURRENTLY`.

use crate::_internal::analysis::mutations::{Mutation, ReindexTargetMutation};

use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_STATS_DEPENDENCY_CAPABILITIES, Rule, RuleCapability, RuleContext, TransitionRecord,
};

pub(crate) struct ConcurrentIndexRule;

impl Rule for ConcurrentIndexRule {
    fn id(&self) -> &'static str {
        "require-concurrent-index"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Index operations block writes (or both reads and writes) when executed synchronously. Add the CONCURRENTLY keyword."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_DEPENDENCY_CAPABILITIES
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateIndex(c) => !c.concurrently,
            Mutation::DropIndex(d) => !d.concurrently,
            _ => false,
        }
    }

    /// Flags `CREATE INDEX` and `DROP INDEX` statements without `CONCURRENTLY` on tables that were not
    /// newly created in the current migration.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // The statement was skipped, so no index was built or dropped.
        if context.result().is_noop() {
            return vec![];
        }
        let mut violations = Vec::new();

        match context.mutation() {
            Mutation::CreateIndex(create) if !create.concurrently => {
                if context.result().is_conflict()
                    && (context.pre_state().relations.contains_key(&create.table)
                        || context.state().relation_is_present(&create.table))
                {
                    return violations;
                }
                if create.only
                    && context
                        .pre_state()
                        .relations
                        .get(&create.table)
                        .is_some_and(|r| r.partition_type.is_some())
                {
                    return violations;
                }
                let baseline_available = context.state().baseline_is_available();
                let is_partitioned = context
                    .pre_state()
                    .relations
                    .get(&create.table)
                    .is_some_and(|r| r.partition_type.is_some());
                let (is_temp, is_stale, baseline_missing, rows, tx_depth, confirmed_empty) =
                    match context.pre_state().relations.get(&create.table) {
                        Some(rel) => {
                            let eff_rows =
                                context.state().effective_estimated_rows(&create.table, rel);
                            let stale = rel.is_stale()
                                && context.state().baseline_relation_is_known(&create.table);
                            let empty = eff_rows == Some(0)
                                && (rel.generation > 0 || (baseline_available && !stale));
                            (
                                rel.persistence == Persistence::Temporary,
                                stale,
                                false,
                                eff_rows.unwrap_or(context.config().default_rows),
                                rel.created_at_tx_depth,
                                empty,
                            )
                        }
                        None => (
                            false,
                            context.state().baseline_covers_object(&create.table),
                            !baseline_available,
                            context.config().default_rows,
                            0,
                            false,
                        ),
                    };

                if is_temp
                    || confirmed_empty
                    || (tx_depth > 0 && tx_depth <= context.state().transaction_depth())
                {
                    return violations;
                }

                if is_stale {
                    let key = format!("{}_stale_{}", self.id(), create.table);
                    violations.push(Violation { source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Index,
                        object_name: create.id.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!("Table {} statistics are stale. Lock evaluations may be inaccurate.", create.table),
                        recipe: "Run ANALYZE to ensure accurate row estimates before structural changes.",
                        dedup_key: Some(key),
                                    sql: None,

                    });
                }

                let tier1_threshold = context.config().rule_tier1_threshold(self.id());
                let tier2_threshold = context.config().rule_tier2_threshold(self.id());

                let tier = if rows >= tier1_threshold {
                    ViolationTier::Tier1
                } else if rows >= tier2_threshold {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };

                let mut reason = format!("Synchronous index creation on {}", create.table);
                if is_stale {
                    reason.push_str(" [WARNING: Based on offline/stale statistics]");
                } else if baseline_missing {
                    reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
                }

                let recipe = if is_partitioned {
                    "PostgreSQL forbids CREATE INDEX CONCURRENTLY on partitioned tables. Create the parent index with CREATE INDEX ... ON ONLY <parent>, build each partition index with CREATE INDEX CONCURRENTLY, then run ALTER INDEX <parent_idx> ATTACH PARTITION <child_idx>."
                } else {
                    self.recipe()
                };
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier,
                    reason,
                    recipe,
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::DropIndex(drop) if !drop.concurrently => {
                let rule_id = "require-concurrent-drop-index";
                let tier1_threshold = context.config().rule_tier1_threshold(self.id());
                let tier2_threshold = context.config().rule_tier2_threshold(self.id());

                // DROP INDEX classification does not emit a stale-statistics finding.

                for id in &drop.ids {
                    if context.pre_state().relations.is_empty() {
                        let rows = context.config().default_rows;
                        let tier = if rows >= tier1_threshold {
                            ViolationTier::Tier1
                        } else if rows >= tier2_threshold {
                            ViolationTier::Tier2
                        } else {
                            ViolationTier::Tier3
                        };

                        violations.push(Violation {
                            source_range: None,
                            rule_id,

                            object_kind: ObjectKind::Index,
                            object_name: id.to_string(),
                            tier,
                            reason: if context.state().baseline_is_available() {
                                format!("Synchronous index drop for {}", id)
                            } else {
                                format!(
                                    "Synchronous index drop for {}{}",
                                    id,
                                    crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                                )
                            },
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    } else {
                        let target_relations = context
                            .pre_state()
                            .indexes
                            .iter()
                            .filter_map(|idx| {
                                (idx.dependent == *id)
                                    .then(|| context.pre_state().relations.get(&idx.referenced))
                                    .flatten()
                            })
                            .collect::<Vec<_>>();
                        if context.result().is_conflict() && !target_relations.is_empty() {
                            continue;
                        }
                        if target_relations.is_empty() {
                            let rows = context.config().default_rows;
                            let tier = if rows >= tier1_threshold {
                                ViolationTier::Tier1
                            } else if rows >= tier2_threshold {
                                ViolationTier::Tier2
                            } else {
                                ViolationTier::Tier3
                            };
                            violations.push(Violation {
                                source_range: None,
                                rule_id,

                                object_kind: ObjectKind::Index,
                                object_name: id.to_string(),
                                tier,
                                reason: if context.state().baseline_is_available() {
                                    format!("Synchronous index drop for {}", id)
                                } else {
                                    format!(
                                        "Synchronous index drop for {}{}",
                                        id,
                                        crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                                    )
                                },
                                recipe: self.recipe(),
                                dedup_key: None,
                                sql: None,
                            });
                        }
                        for rel in target_relations {
                            if rel.persistence == Persistence::Temporary
                                || (rel.created_at_tx_depth > 0
                                    && rel.created_at_tx_depth
                                        <= context.state().transaction_depth())
                            {
                                continue;
                            }

                            let rows = rel.estimated_rows.unwrap_or(context.config().default_rows);
                            let tier = if rows >= tier1_threshold {
                                ViolationTier::Tier1
                            } else if rows >= tier2_threshold {
                                ViolationTier::Tier2
                            } else {
                                ViolationTier::Tier3
                            };

                            let reason = format!("Synchronous index drop for {} on {}", id, rel.id);
                            let recipe = if rel.partition_type.is_some() {
                                "PostgreSQL does not support DROP INDEX CONCURRENTLY on partitioned tables; drop or detach leaf partition indexes individually during a low-traffic window with lock_timeout set."
                            } else {
                                self.recipe()
                            };

                            violations.push(Violation {
                                source_range: None,
                                rule_id,

                                object_kind: ObjectKind::Index,
                                object_name: id.to_string(),
                                tier,
                                reason,
                                recipe,
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
        violations
    }
}

pub(crate) struct RequireConcurrentReindexRule;

impl Rule for RequireConcurrentReindexRule {
    fn id(&self) -> &'static str {
        "require-concurrent-reindex"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Reindexing a table or index without `concurrently` holds a lock that blocks writes (and reads, for some targets) for the duration. Use `CONCURRENTLY` where PostgreSQL allows it."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        &[]
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Reindex {
                concurrently: false,
                ..
            }
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if let Mutation::Reindex {
            target,
            concurrently,
        } = context.mutation()
            && !*concurrently
        {
            violations.extend(Self::evaluate_target(context, target.as_ref()));
        }

        violations
    }
}

impl RequireConcurrentReindexRule {
    /// Flag a non-concurrent REINDEX. Targets where PostgreSQL rejects
    /// `CONCURRENTLY` are exempt, since there is no correct alternative.
    fn evaluate_target(
        context: &RuleContext<'_>,
        target: Option<&ReindexTargetMutation>,
    ) -> Vec<Violation> {
        let Some(target) = target else {
            return vec![Violation {
                source_range: None,
                rule_id: RequireConcurrentReindexRule.id(),

                object_kind: ObjectKind::Unknown,
                object_name: "unknown".to_string(),
                tier: ViolationTier::Tier1,
                reason: "Synchronous REINDEX with no resolvable target".to_string(),
                recipe: RequireConcurrentReindexRule.recipe(),
                dedup_key: None,
                sql: None,
            }];
        };

        // REINDEX SYSTEM does not accept CONCURRENTLY, so demanding it is a false positive.
        if matches!(target, ReindexTargetMutation::System(_)) {
            return vec![];
        }

        // A temporary relation cannot be reindexed concurrently; the synchronous
        // form is the only legal statement, so there is nothing to report.
        if context.state().reindex_target_is_temporary(target) {
            return vec![];
        }

        if let ReindexTargetMutation::Index(id) = target
            && context.state().index_backs_exclusion_constraint(id)
        {
            return vec![];
        }

        let object_kind = match target {
            ReindexTargetMutation::Database(_) | ReindexTargetMutation::System(_) => {
                ObjectKind::Database
            }
            ReindexTargetMutation::Schema(_) => ObjectKind::Schema,
            ReindexTargetMutation::Table(_) => ObjectKind::Table,
            ReindexTargetMutation::Index(_) => ObjectKind::Index,
        };
        let target_name = target.object_name();
        let tier = Self::tier_for_target(context, target);
        let mut reason = format!("Synchronous REINDEX on {target_name}");
        let table_unknown_without_baseline = !context.state().baseline_is_available()
            && match target {
                ReindexTargetMutation::Table(id) => !context.pre_state().relations.contains_key(id),
                ReindexTargetMutation::Index(idx_id) => {
                    let table_id = context
                        .pre_state()
                        .indexes
                        .iter()
                        .find(|edge| &edge.dependent == idx_id)
                        .map(|edge| &edge.referenced);
                    table_id.is_none_or(|id| !context.pre_state().relations.contains_key(id))
                }
                ReindexTargetMutation::Schema(_)
                | ReindexTargetMutation::Database(_)
                | ReindexTargetMutation::System(_) => false,
            };
        if table_unknown_without_baseline {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        }

        vec![Violation {
            source_range: None,
            rule_id: RequireConcurrentReindexRule.id(),

            object_kind,
            object_name: target_name.clone(),
            tier,
            reason,
            recipe: RequireConcurrentReindexRule.recipe(),
            dedup_key: Some(format!(
                "{}_{}",
                RequireConcurrentReindexRule.id(),
                target_name
            )),
            sql: None,
        }]
    }

    /// Size-scale `REINDEX TABLE` / `REINDEX INDEX` against synced baseline row counts so
    /// empty or tiny tables emit `Tier3` instead of `Tier1`, while keeping `Tier1` for large
    /// tables, schemas, databases, unknown counts, and migration-created tables.
    fn tier_for_target(context: &RuleContext<'_>, target: &ReindexTargetMutation) -> ViolationTier {
        if !context.state().baseline_is_available() {
            return ViolationTier::Tier1;
        }
        let table_id = match target {
            ReindexTargetMutation::Table(id) => Some(id.clone()),
            ReindexTargetMutation::Index(idx_id) => context
                .pre_state()
                .indexes
                .iter()
                .find(|edge| &edge.dependent == idx_id)
                .map(|edge| edge.referenced.clone()),
            ReindexTargetMutation::Schema(_)
            | ReindexTargetMutation::Database(_)
            | ReindexTargetMutation::System(_) => None,
        };
        let Some(table_id) = table_id else {
            return ViolationTier::Tier1;
        };
        let Some(rel) = context.pre_state().relations.get(&table_id) else {
            return ViolationTier::Tier1;
        };
        if rel.generation > 0 {
            return ViolationTier::Tier1;
        }
        let Some(rows) = context.state().effective_estimated_rows(&table_id, rel) else {
            return ViolationTier::Tier1;
        };
        let tier1 = context
            .config()
            .rule_tier1_threshold(RequireConcurrentReindexRule.id());
        let tier2 = context
            .config()
            .rule_tier2_threshold(RequireConcurrentReindexRule.id());
        if rows >= tier1 {
            ViolationTier::Tier1
        } else if rows >= tier2 {
            ViolationTier::Tier2
        } else {
            ViolationTier::Tier3
        }
    }
}

fn normalize_base_type_name(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_schema = trimmed.strip_prefix("pg_catalog.").unwrap_or(&trimmed);
    let base = without_schema
        .split('(')
        .next()
        .unwrap_or(without_schema)
        .trim();
    base.strip_suffix("[]").unwrap_or(base).trim().to_string()
}

fn varchar_length_bound(raw: &str) -> Option<usize> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let open = trimmed.find('(')?;
    let close = trimmed[open + 1..].find(')')?;
    trimmed[open + 1..open + 1 + close].trim().parse().ok()
}

fn is_wide_btree_type(raw: &str) -> bool {
    let base = normalize_base_type_name(raw);
    match base.as_str() {
        "text" | "jsonb" | "json" | "bytea" | "xml" => true,
        "varchar" | "character varying" => match varchar_length_bound(raw) {
            None => true,
            // varchar(n) counts characters, while UTF-8 can take up to 4 bytes per char.
            Some(len) => len.saturating_mul(4) > 2000,
        },
        _ => false,
    }
}

fn is_scalar_btree_gist_type(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.ends_with("[]") || trimmed.ends_with(" array") {
        return false;
    }
    let base = normalize_base_type_name(raw);
    matches!(
        base.as_str(),
        "int2"
            | "smallint"
            | "int4"
            | "integer"
            | "int"
            | "int8"
            | "bigint"
            | "float4"
            | "real"
            | "float8"
            | "double precision"
            | "numeric"
            | "decimal"
            | "text"
            | "varchar"
            | "character varying"
            | "char"
            | "character"
            | "bpchar"
            | "uuid"
            | "date"
            | "time"
            | "time without time zone"
            | "timetz"
            | "time with time zone"
            | "timestamp"
            | "timestamp without time zone"
            | "timestamptz"
            | "timestamp with time zone"
            | "interval"
            | "bool"
            | "boolean"
            | "bytea"
            | "money"
            | "macaddr"
            | "macaddr8"
            | "oid"
    )
}

pub(crate) struct InvalidIndexIfNotExistsRule;

impl Rule for InvalidIndexIfNotExistsRule {
    fn id(&self) -> &'static str {
        "invalid-index-if-not-exists"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "DROP INDEX CONCURRENTLY the INVALID index and recreate it with CREATE INDEX CONCURRENTLY (on partitioned tables, create child indexes concurrently and attach them with ALTER INDEX ... ATTACH PARTITION); IF NOT EXISTS silently skips INVALID indexes."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_DEPENDENCY_CAPABILITIES
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateIndex(c) if c.if_not_exists)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if !context.result().is_noop() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        if !create.if_not_exists {
            return Vec::new();
        }
        let is_invalid = context.pre_state().indexes.iter().any(|edge| {
            edge.dependent == create.id
                && matches!(
                    &edge.kind,
                    crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                        definition,
                        ..
                    } if !definition.valid
                )
        }) || context.state().local.graph.edges().iter().any(|edge| {
            edge.dependent == create.id
                && matches!(
                    &edge.kind,
                    crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                        definition,
                        ..
                    } if !definition.valid
                )
        });
        if !is_invalid {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Index,
            object_name: create.id.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "CREATE INDEX IF NOT EXISTS {} silently skips an existing INVALID index on {}; queries will not use it until it is dropped and rebuilt",
                create.id, create.table
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct RequireExplicitIndexNameRule;

impl Rule for RequireExplicitIndexNameRule {
    fn id(&self) -> &'static str {
        "require-explicit-index-name"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Provide an explicit index name in CREATE INDEX so future migrations and DROP INDEX CONCURRENTLY statements can reference it deterministically."
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateIndex(c) if !c.explicit_name)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        if create.explicit_name {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Index,
            object_name: create.table.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "CREATE INDEX on {} omits an explicit index name and relies on PostgreSQL auto-generated naming",
                create.table
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

fn plain_key_columns_with_slot(
    create: &crate::_internal::analysis::mutations::CreateIndex,
) -> Vec<(usize, &str)> {
    if create.key_expressions.is_empty() {
        return create
            .key_columns
            .iter()
            .enumerate()
            .map(|(i, c)| (i, c.as_str()))
            .collect();
    }
    let mut cols = create.key_columns.iter();
    let mut out = Vec::new();
    for (slot, expr) in create.key_expressions.iter().enumerate() {
        if expr.is_none()
            && let Some(col) = cols.next()
        {
            out.push((slot, col.as_str()));
        }
    }
    out
}

pub(crate) struct PreferJsonbPathOpsRule;

impl Rule for PreferJsonbPathOpsRule {
    fn id(&self) -> &'static str {
        "prefer-jsonb-path-ops"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }

    fn recipe(&self) -> &'static str {
        "If queries only use containment (@>, @?, @@) operators on jsonb, use the jsonb_path_ops operator class for a smaller and faster GIN index."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateIndex(c)
                if c.using_method
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("gin"))
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        if !create
            .using_method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("gin"))
        {
            return Vec::new();
        }
        let Some(rel) = context.pre_state().relations.get(&create.table) else {
            return Vec::new();
        };
        let mut violations = Vec::new();
        for (idx, col_name) in plain_key_columns_with_slot(create) {
            let is_jsonb = rel
                .get_column(col_name)
                .and_then(|c| c.data_type.as_deref())
                .is_some_and(|ty| normalize_base_type_name(ty) == "jsonb");
            if !is_jsonb {
                continue;
            }
            let has_path_ops = create
                .key_opclasses
                .get(idx)
                .and_then(|o| o.as_ref())
                .is_some_and(|o| o.name.eq_ignore_ascii_case("jsonb_path_ops"));
            if !has_path_ops {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "GIN index {} on jsonb column {}.{} uses default jsonb_ops rather than jsonb_path_ops",
                        create.id, create.table, col_name
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
        }
        violations
    }
}

pub(crate) struct BtreeIndexRowSizeRule;

impl Rule for BtreeIndexRowSizeRule {
    fn id(&self) -> &'static str {
        "btree-index-row-size"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Avoid B-tree indexing unbounded text/jsonb/bytea columns; index a hash/prefix expression, use a GIN/GiST/hash index, or constrain column width."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateIndex(c)
                if c.using_method
                    .as_deref()
                    .is_none_or(|m| m.eq_ignore_ascii_case("btree"))
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        if !create
            .using_method
            .as_deref()
            .is_none_or(|m| m.eq_ignore_ascii_case("btree"))
        {
            return Vec::new();
        }
        let Some(rel) = context.pre_state().relations.get(&create.table) else {
            return Vec::new();
        };
        let mut violations = Vec::new();
        for col_name in plain_key_columns_with_slot(create)
            .into_iter()
            .map(|(_, c)| c)
            .chain(create.included_columns.iter().map(String::as_str))
        {
            if let Some(ty) = rel
                .get_column(col_name)
                .and_then(|c| c.data_type.as_deref())
                && is_wide_btree_type(ty)
            {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "B-tree index {} includes wide/unbounded column {}.{} ({}); values exceeding ~2704 bytes fail with SQLSTATE 54000",
                        create.id, create.table, col_name, ty
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                });
            }
        }
        violations
    }
}

pub(crate) struct IndexBlocksHotUpdatesRule;

impl Rule for IndexBlocksHotUpdatesRule {
    fn id(&self) -> &'static str {
        "index-blocks-hot-updates"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }

    fn recipe(&self) -> &'static str {
        "Ensure the indexed column(s) are not updated frequently; indexes on mutable columns prevent PostgreSQL Heap-Only Tuple (HOT) updates (BRIN is exempt on PostgreSQL 16+) and increase table/index bloat."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateIndex(_))
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        if create
            .using_method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("brin"))
            && context.state().pg_version().conservative_num() >= 160_000
        {
            return Vec::new();
        }
        let Some(rel) = context.pre_state().relations.get(&create.table) else {
            return Vec::new();
        };
        if rel.persistence == Persistence::Temporary || rel.generation > 0 {
            return Vec::new();
        }
        let pk_cols: std::collections::HashSet<String> = context
            .pre_state()
            .indexes
            .iter()
            .filter_map(|edge| {
                if edge.referenced != create.table {
                    return None;
                }
                let is_pk = context.pre_state().constraints.values().any(|c| {
                    c.table_id == create.table
                        && c.kind == crate::_internal::model::constraint::ConstraintKind::PrimaryKey
                        && c.backing_index.as_ref() == Some(&edge.dependent)
                });
                if !is_pk {
                    return None;
                }
                match &edge.kind {
                    crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                        definition,
                        ..
                    } => Some(
                        definition
                            .keys
                            .iter()
                            .filter_map(|k| match &k.kind {
                                crate::_internal::model::index::IndexKeyKind::Column(c) => {
                                    Some(c.clone())
                                }
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                }
            })
            .flatten()
            .collect();

        let mut seen = std::collections::HashSet::new();
        let mut non_pk_cols: Vec<String> = Vec::new();
        for col in create
            .key_columns
            .iter()
            .chain(create.included_columns.iter())
        {
            if !pk_cols.contains(col.as_str()) && seen.insert(col.clone()) {
                non_pk_cols.push(col.clone());
            }
        }
        for expr in create.key_expressions.iter().flatten() {
            if let Some(cols) = expr.referenced_columns() {
                for col in cols {
                    if !pk_cols.contains(col.as_str()) && seen.insert(col.clone()) {
                        non_pk_cols.push(col);
                    }
                }
            }
        }
        if non_pk_cols.is_empty() {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Index,
            object_name: create.id.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "Index {} on {} covers non-PK column(s) ({}), which prevents HOT updates whenever those columns are modified",
                create.id,
                create.table,
                non_pk_cols.join(", ")
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct RedundantIndexPrefixRule;

impl Rule for RedundantIndexPrefixRule {
    fn id(&self) -> &'static str {
        "redundant-index-prefix"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Reuse the existing composite B-tree index whose leading columns already cover this lookup, or drop the redundant narrower index after verifying query plans."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateIndex(c)
                if c.using_method
                    .as_deref()
                    .is_none_or(|m| m.eq_ignore_ascii_case("btree"))
                    && !c.key_columns.is_empty()
                    && c.key_expressions.iter().all(Option::is_none)
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        if !create
            .using_method
            .as_deref()
            .is_none_or(|m| m.eq_ignore_ascii_case("btree"))
            || create.key_columns.is_empty()
            || create.key_expressions.iter().any(Option::is_some)
        {
            return Vec::new();
        }
        let mut violations = Vec::new();
        for edge in &context.pre_state().indexes {
            if edge.referenced != create.table || edge.dependent == create.id {
                continue;
            }
            let crate::_internal::analysis::graph::DependencyKind::IndexOnRelation {
                definition,
                ..
            } = &edge.kind
            else {
                continue;
            };
            if !definition.valid
                || definition.unestablished
                || definition.expression_keys > 0
                || !definition
                    .method
                    .as_deref()
                    .is_none_or(|m| m.eq_ignore_ascii_case("btree"))
                || definition.predicate != create.predicate
            {
                continue;
            }
            let existing_cols: Vec<&str> = definition
                .keys
                .iter()
                .filter_map(|k| match &k.kind {
                    crate::_internal::model::index::IndexKeyKind::Column(c) => Some(c.as_str()),
                    _ => None,
                })
                .collect();
            if existing_cols.len() != definition.keys.len() || existing_cols.is_empty() {
                continue;
            }
            let new_cols: Vec<&str> = create.key_columns.iter().map(String::as_str).collect();
            let prefix_len = existing_cols.len().min(new_cols.len());
            let keys_compatible = (0..prefix_len).all(|i| {
                if existing_cols[i] != new_cols[i] {
                    return false;
                }
                let opclass_ok = match create.key_opclasses.get(i).and_then(Option::as_ref) {
                    None => matches!(
                        definition.keys[i].opclass,
                        crate::_internal::model::index::KeyOpclass::Default(_)
                    ),
                    Some(written) => matches!(
                        &definition.keys[i].opclass,
                        crate::_internal::model::index::KeyOpclass::Explicit(resolved)
                            if resolved.name == written.name
                    ),
                };
                let collation_ok = match create.key_collations.get(i).and_then(Option::as_ref) {
                    None => matches!(
                        definition.keys[i].collation,
                        crate::_internal::model::index::KeyCollation::NotCollatable
                            | crate::_internal::model::index::KeyCollation::Derived
                    ),
                    Some(written) => matches!(
                        &definition.keys[i].collation,
                        crate::_internal::model::index::KeyCollation::Resolved(resolved)
                            if resolved.name == written.name
                    ),
                };
                opclass_ok && collation_ok
            });
            if !keys_compatible {
                continue;
            }
            let existing_included = definition.included_column_names();
            let existing_covers_new_included = create.included_columns.iter().all(|inc| {
                existing_cols.contains(&inc.as_str()) || existing_included.contains(inc)
            });
            let new_covers_existing_included = existing_included.iter().all(|inc| {
                new_cols.contains(&inc.as_str()) || create.included_columns.contains(inc)
            });
            if !create.unique
                && existing_cols.len() >= new_cols.len()
                && existing_covers_new_included
            {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Index {} ({}) on {} is a redundant prefix of existing index {} ({})",
                        create.id,
                        new_cols.join(", "),
                        create.table,
                        edge.dependent,
                        existing_cols.join(", ")
                    ),
                    recipe: self.recipe(),
                    dedup_key: Some(format!("{}:{}:{}", self.id(), create.id, edge.dependent)),
                    sql: None,
                });
            } else if !definition.unique
                && new_cols.len() > existing_cols.len()
                && new_covers_existing_included
            {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "Index {} ({}) on {} makes existing index {} ({}) a redundant prefix",
                        create.id,
                        new_cols.join(", "),
                        create.table,
                        edge.dependent,
                        existing_cols.join(", ")
                    ),
                    recipe: self.recipe(),
                    dedup_key: Some(format!("{}:{}:{}", self.id(), create.id, edge.dependent)),
                    sql: None,
                });
            }
        }
        violations
    }
}

pub(crate) struct PgvectorHnswParamsRule;

impl Rule for PgvectorHnswParamsRule {
    fn id(&self) -> &'static str {
        "pgvector-hnsw-params"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Specify explicit WITH (m = ..., ef_construction = ...) parameters for HNSW indexes (with ef_construction >= 2 * m) or WITH (lists = ...) for IVFFlat indexes."
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateIndex(c)
                if c.using_method
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("hnsw") || m.eq_ignore_ascii_case("ivfflat"))
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::CreateIndex(create) = context.mutation() else {
            return Vec::new();
        };
        let Some(method) = create.using_method.as_deref() else {
            return Vec::new();
        };
        if method.eq_ignore_ascii_case("hnsw") {
            let m_opt = create
                .options
                .iter()
                .find(|o| o.namespace.is_none() && o.name.eq_ignore_ascii_case("m"));
            let ef_opt = create
                .options
                .iter()
                .find(|o| o.namespace.is_none() && o.name.eq_ignore_ascii_case("ef_construction"));
            if m_opt.is_none() || ef_opt.is_none() {
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "HNSW index {} on {} omits explicit WITH (m, ef_construction) parameters",
                        create.id, create.table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
            if let (Some(m_val), Some(ef_val)) = (
                m_opt
                    .and_then(|o| o.value.as_deref())
                    .and_then(|v| v.parse::<u64>().ok()),
                ef_opt
                    .and_then(|o| o.value.as_deref())
                    .and_then(|v| v.parse::<u64>().ok()),
            ) && ef_val < m_val.saturating_mul(2)
            {
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "HNSW index {} on {} sets ef_construction ({ef_val}) below 2 * m ({m_val}), which pgvector rejects",
                        create.id, create.table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
        } else if method.eq_ignore_ascii_case("ivfflat") {
            let has_lists = create
                .options
                .iter()
                .any(|o| o.namespace.is_none() && o.name.eq_ignore_ascii_case("lists"));
            if !has_lists {
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "IVFFlat index {} on {} omits explicit WITH (lists = ...) parameter",
                        create.id, create.table
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
        }
        Vec::new()
    }
}

pub(crate) struct RequireBtreeGistExtensionRule;

impl Rule for RequireBtreeGistExtensionRule {
    fn id(&self) -> &'static str {
        "require-btree-gist-extension"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Install the btree_gist extension (CREATE EXTENSION IF NOT EXISTS btree_gist) before creating GiST indexes or EXCLUDE USING gist constraints on scalar B-tree column types."
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateIndex(c) => c
                .using_method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("gist")),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddExcludeConstraint { .. }
            ),
            Mutation::CreateTable(create) => create.table_constraints.iter().any(|tc| {
                matches!(
                    tc,
                    crate::_internal::analysis::facts::TableConstraintFact::Exclude { .. }
                )
            }),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let has_btree_gist = matches!(
            context.state().local.extensions.get("btree_gist"),
            Some(crate::_internal::model::extension::ExtensionOverlay::Present(_))
        );
        if has_btree_gist {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateIndex(create)
                if create
                    .using_method
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("gist")) =>
            {
                let Some(rel) = context.pre_state().relations.get(&create.table) else {
                    return Vec::new();
                };
                let scalar_cols: Vec<&str> = create
                    .key_columns
                    .iter()
                    .filter(|col| {
                        rel.get_column(col)
                            .and_then(|c| c.data_type.as_deref())
                            .is_some_and(is_scalar_btree_gist_type)
                    })
                    .map(String::as_str)
                    .collect();
                if scalar_cols.is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Index,
                    object_name: create.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "GiST index {} on {} indexes scalar column(s) ({}) without the btree_gist extension installed",
                        create.id,
                        create.table,
                        scalar_cols.join(", ")
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }]
            }
            Mutation::AlterTable(alter) => {
                let crate::_internal::analysis::mutations::AlterTableActionMutation::AddExcludeConstraint {
                    using_method,
                    columns,
                    ..
                } = &alter.action
                else {
                    return Vec::new();
                };
                if !using_method
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("gist"))
                {
                    return Vec::new();
                }
                let Some(rel) = context.pre_state().relations.get(&alter.id) else {
                    return Vec::new();
                };
                let scalar_cols: Vec<&str> = columns
                    .iter()
                    .filter(|col| {
                        rel.get_column(col)
                            .and_then(|c| c.data_type.as_deref())
                            .is_some_and(is_scalar_btree_gist_type)
                    })
                    .map(String::as_str)
                    .collect();
                if scalar_cols.is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: alter.id.to_string(),
                    tier: self.default_tier(),
                    reason: format!(
                        "EXCLUDE USING gist constraint on {} references scalar column(s) ({}) without the btree_gist extension installed",
                        alter.id,
                        scalar_cols.join(", ")
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }]
            }
            Mutation::CreateTable(create) => {
                let mut violations = Vec::new();
                for tc in &create.table_constraints {
                    if let crate::_internal::analysis::facts::TableConstraintFact::Exclude {
                        using_method,
                        columns,
                        ..
                    } = tc
                        && using_method
                            .as_deref()
                            .is_some_and(|m| m.eq_ignore_ascii_case("gist"))
                    {
                        let scalar_cols: Vec<&str> = columns
                            .iter()
                            .filter(|col| {
                                create
                                    .columns
                                    .iter()
                                    .find(|c| &c.name == *col)
                                    .and_then(|c| c.ty.as_deref())
                                    .is_some_and(is_scalar_btree_gist_type)
                            })
                            .map(String::as_str)
                            .collect();
                        if !scalar_cols.is_empty() {
                            violations.push(Violation {
                                source_range: None,
                                rule_id: self.id(),
                                object_kind: ObjectKind::Table,
                                object_name: create.id.to_string(),
                                tier: self.default_tier(),
                                reason: format!(
                                    "EXCLUDE USING gist constraint on {} references scalar column(s) ({}) without the btree_gist extension installed",
                                    create.id,
                                    scalar_cols.join(", ")
                                ),
                                recipe: self.recipe(),
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    }
                }
                violations
            }
            _ => Vec::new(),
        }
    }
}
