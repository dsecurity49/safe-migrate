//! Logical replication and CDC safety rules (Batch 8):
//! - `publication-missing-replica-identity`
//! - `ban-replica-identity-downgrade`
//! - `replicated-table-breaking-ddl`
//! - `publication-row-filter-eviction`
//! - `replica-identity-column-mismatch`
//! - `unbounded-replica-identity-full`
//! - `concurrent-subscription-in-transaction`
//! - `subscription-uncoordinated-teardown`
//! - `unreplicated-sequence-warning`

use crate::_internal::analysis::evidence::EvidenceCode;
use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::expr_visitor::ExprVisitor;
use crate::_internal::analysis::facts::{
    AlterPublicationActionFact, AlterSubscriptionActionFact, AttributeFact, ColumnGeneration,
    DmlConflictActionFact, DmlKind, DmlMergeActionFact, PublicationObjectFact,
    PublicationRowFilter, PublicationScope,
};
use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::{
    AlterTableActionMutation, Mutation, ReplicaIdentityMutation,
};
use crate::_internal::analysis::state::{AnalysisState, PreState};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::{CAPABILITY_LOGICAL_SLOTS, CAPABILITY_PUB_REL_COLUMNS};
use crate::_internal::model::constraint::ConstraintKind;
use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use crate::_internal::model::replication::PublicationState;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_RELATION_CAPABILITIES, BASELINE_STATS_CAPABILITIES, Rule, RuleCapability, RuleContext,
    TRANSACTION_CAPABILITIES, TransitionRecord,
};
use std::collections::BTreeSet;

fn publication_publishes_op(publication: &PublicationState, op: &str) -> bool {
    publication.params.iter().any(|p| {
        p.name == "publish"
            && p.value
                .as_deref()
                .unwrap_or("")
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(op))
    })
}

fn publication_publishes_generated_stored(publication: &PublicationState) -> bool {
    publication.params.iter().any(|p| {
        p.name == "publish_generated_columns"
            && p.value
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("stored"))
    })
}

fn table_matches_pub_object(
    state: &AnalysisState,
    pub_table_name: &crate::_internal::ast::identifiers::QualifiedName,
    only: bool,
    resolved_target: &ObjectId,
) -> bool {
    let pub_table_id = state.resolve_relation_id(pub_table_name);
    let pub_table = state.local.graph.resolve_rename(&pub_table_id);
    if pub_table == resolved_target {
        return true;
    }
    !only
        && state
            .local
            .graph
            .partition_descendants(pub_table)
            .iter()
            .any(|desc| state.local.graph.resolve_rename(desc) == resolved_target)
}

fn publication_includes_table(
    state: &AnalysisState,
    publication: &PublicationState,
    table_id: &ObjectId,
) -> bool {
    let resolved = state.local.graph.resolve_rename(table_id);
    let current_schema = state.creation_schema().unwrap_or("public");
    match &publication.scope {
        PublicationScope::AllTables { except } => !except
            .iter()
            .any(|name| name == &resolved.name || name == &resolved.to_string()),
        PublicationScope::Explicit(objects) => objects.iter().any(|obj| match obj {
            PublicationObjectFact::Table { name, only, .. } => {
                table_matches_pub_object(state, name, *only, resolved)
            }
            PublicationObjectFact::SchemaTables { schema, .. } => &resolved.schema == schema,
            PublicationObjectFact::CurrentSchemaShorthand => resolved.schema == current_schema,
            PublicationObjectFact::Unknown => false,
        }),
    }
}

fn table_publications<'a>(
    state: &'a AnalysisState,
    pre_state: &'a PreState,
    table_id: &ObjectId,
) -> Vec<&'a PublicationState> {
    pre_state
        .publications
        .values()
        .filter(|pub_state| publication_includes_table(state, pub_state, table_id))
        .collect()
}

fn table_is_in_explicit_publication(
    state: &AnalysisState,
    pre_state: &PreState,
    table_id: &ObjectId,
) -> bool {
    let resolved = state.local.graph.resolve_rename(table_id);
    pre_state
        .publications
        .values()
        .any(|pub_state| match &pub_state.scope {
            PublicationScope::Explicit(objects) => objects.iter().any(|obj| match obj {
                PublicationObjectFact::Table { name, .. } => {
                    state.resolve_relation_id(name) == *resolved
                }
                _ => false,
            }),
            PublicationScope::AllTables { .. } => false,
        })
}

fn effective_replica_identity_columns(
    pre_state: &PreState,
    table_id: &ObjectId,
    rel: &RelationState,
) -> Option<BTreeSet<String>> {
    match rel.replica_identity.as_deref() {
        Some("f") | Some("FULL") | Some("i") | Some("INDEX") => None, // FULL covers all; bare 'i' has unknown index name
        Some("n") | Some("NOTHING") | Some("USING INDEX") => Some(BTreeSet::new()),
        Some(s) if s.starts_with("USING INDEX ") => {
            let idx_name = s.trim_start_matches("USING INDEX ").trim();
            let mut cols = BTreeSet::new();
            for edge in &pre_state.indexes {
                if let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind
                    && edge.referenced == *table_id
                    && edge.dependent.name == idx_name
                {
                    for k in definition.key_column_names() {
                        cols.insert(k);
                    }
                    return Some(cols);
                }
            }
            Some(cols)
        }
        None | Some("d") | Some("DEFAULT") => {
            let mut cols = BTreeSet::new();
            for ((tid, cname), constraint) in &pre_state.constraints {
                if tid == table_id && constraint.kind == ConstraintKind::PrimaryKey {
                    if let Some(ref backing) = constraint.backing_index {
                        for edge in &pre_state.indexes {
                            if let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind
                                && edge.referenced == *table_id
                                && edge.dependent == *backing
                            {
                                for k in definition.key_column_names() {
                                    cols.insert(k);
                                }
                            }
                        }
                    }
                    return Some(cols);
                }
                let _ = cname;
            }
            Some(cols)
        }
        _ => Some(BTreeSet::new()),
    }
}

fn has_valid_replica_identity(
    pre_state: &PreState,
    table_id: &ObjectId,
    rel: &RelationState,
) -> bool {
    match effective_replica_identity_columns(pre_state, table_id, rel) {
        None => true, // FULL
        Some(cols) => !cols.is_empty(),
    }
}

fn collect_expr_ir_columns(ir: &ExprIr, table_name: &str, out: &mut BTreeSet<String>) {
    match ir {
        ExprIr::ColumnRef(c) => {
            out.insert(c.clone());
        }
        ExprIr::FunctionCall { name, args } if name == "<field>" => {
            if let [ExprIr::ColumnRef(tbl), ExprIr::Literal(col)] = args.as_slice()
                && tbl == table_name
            {
                out.insert(col.clone());
            }
        }
        ExprIr::FunctionCall { args, .. } => {
            for arg in args {
                collect_expr_ir_columns(arg, table_name, out);
            }
        }
        ExprIr::BinaryOp { left, right, .. } => {
            collect_expr_ir_columns(left, table_name, out);
            collect_expr_ir_columns(right, table_name, out);
        }
        ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => {
            collect_expr_ir_columns(expr, table_name, out);
        }
        ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => {}
    }
}

fn row_filter_columns(rf: &PublicationRowFilter, table_name: &str) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    match rf {
        PublicationRowFilter::Parsed(ir) => collect_expr_ir_columns(ir, table_name, &mut cols),
        PublicationRowFilter::CatalogSql(sql) => {
            if let Some(ir) = ExprVisitor::parse_expression_preserving_partials(sql) {
                collect_expr_ir_columns(&ir, table_name, &mut cols);
            }
        }
    }
    cols
}

fn sub_bool_opt(params: Option<&[AttributeFact]>, name: &str) -> Option<bool> {
    params.and_then(|list| {
        list.iter()
            .rfind(|p| p.name.eq_ignore_ascii_case(name))
            .map(|p| match p.value.as_deref() {
                None => true,
                Some(v) => matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "true" | "on" | "1" | "yes"
                ),
            })
    })
}

fn sub_str_opt<'a>(params: Option<&'a [AttributeFact]>, name: &str) -> Option<&'a str> {
    params.and_then(|list| {
        list.iter()
            .rfind(|p| p.name.eq_ignore_ascii_case(name))
            .and_then(|p| p.value.as_deref())
    })
}

// ============================================================================
// 1. publication-missing-replica-identity
// ============================================================================
pub(crate) struct PublicationMissingReplicaIdentityRule;

impl PublicationMissingReplicaIdentityRule {
    const ID: &'static str = "publication-missing-replica-identity";
    const RECIPE: &'static str = "Add a PRIMARY KEY or set `ALTER TABLE ... REPLICA IDENTITY USING INDEX <unique_idx>` (or `FULL` on small tables) before running UPDATE, DELETE, or MERGE on a published table.";
}

impl Rule for PublicationMissingReplicaIdentityRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        matches!(transition.mutation(), Mutation::Dml(dml) if transition.pre_state().relations.contains_key(&dml.target_id))
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        let performs_update = dml.kind == DmlKind::Update
            || dml
                .on_conflict
                .as_ref()
                .is_some_and(|oc| matches!(oc.action, DmlConflictActionFact::DoUpdate { .. }))
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Update { .. }));
        let performs_delete = dml.kind == DmlKind::Delete
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Delete));
        if !performs_update && !performs_delete {
            return Vec::new();
        }
        let pre = context.pre_state();
        let Some(rel) = pre.relations.get(&dml.target_id) else {
            return Vec::new();
        };
        if rel.kind != RelationKind::Table
            || rel.partition_type.is_some()
            || rel.persistence != Persistence::Permanent
        {
            return Vec::new();
        }
        if has_valid_replica_identity(pre, &dml.target_id, rel) {
            return Vec::new();
        }
        let pubs = table_publications(context.state(), pre, &dml.target_id);
        let pub_update =
            performs_update && pubs.iter().any(|p| publication_publishes_op(p, "update"));
        let pub_delete =
            performs_delete && pubs.iter().any(|p| publication_publishes_op(p, "delete"));
        if !pub_update && !pub_delete {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: Self::ID,
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier: ViolationTier::Tier1,
            reason: format!(
                "Published table '{}' has no usable replica identity for UPDATE/DELETE (SQLSTATE 55000).",
                dml.target_id
            ),
            recipe: Self::RECIPE,
            dedup_key: Some(format!("{}_{}", Self::ID, dml.target_id)),
            sql: None,
        }]
    }
}

// ============================================================================
// 2. ban-replica-identity-downgrade
// ============================================================================
pub(crate) struct BanReplicaIdentityDowngradeRule;

impl BanReplicaIdentityDowngradeRule {
    const ID: &'static str = "ban-replica-identity-downgrade";
    const RECIPE: &'static str = "Keep a valid PRIMARY KEY or REPLICA IDENTITY USING INDEX on published tables before dropping constraints, indexes, or changing REPLICA IDENTITY.";
}

impl Rule for BanReplicaIdentityDowngradeRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let pre = context.pre_state();
        let state = context.state();
        match context.mutation() {
            Mutation::AlterTable(alter) => {
                let Some(rel) = pre.relations.get(&alter.id) else {
                    return Vec::new();
                };
                if rel.kind != RelationKind::Table || rel.persistence != Persistence::Permanent {
                    return Vec::new();
                }
                let pubs = table_publications(state, pre, &alter.id);
                let publishes_ud = pubs.iter().any(|p| {
                    publication_publishes_op(p, "update") || publication_publishes_op(p, "delete")
                });
                if !publishes_ud {
                    return Vec::new();
                }
                let downgrades = match &alter.action {
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Nothing,
                    } => true,
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Default,
                    } => !pre.constraints.iter().any(|((tid, _), c)| {
                        tid == &alter.id && c.kind == ConstraintKind::PrimaryKey
                    }),
                    AlterTableActionMutation::DropConstraint { name, .. } => {
                        let is_default_ri = matches!(
                            rel.replica_identity.as_deref(),
                            None | Some("d") | Some("DEFAULT")
                        );
                        is_default_ri
                            && pre
                                .constraints
                                .get(&(alter.id.clone(), name.clone()))
                                .is_some_and(|c| c.kind == ConstraintKind::PrimaryKey)
                    }
                    AlterTableActionMutation::DropColumn { name, .. } => {
                        let is_default_ri = matches!(
                            rel.replica_identity.as_deref(),
                            None | Some("d") | Some("DEFAULT")
                        );
                        let pk_uses_col = is_default_ri
                            && effective_replica_identity_columns(pre, &alter.id, rel)
                                .is_some_and(|cols| cols.contains(name));
                        let idx_uses_col = rel
                            .replica_identity
                            .as_deref()
                            .and_then(|s| s.strip_prefix("USING INDEX "))
                            .is_some_and(|idx_name| {
                                pre.indexes.iter().any(|edge| {
                                    if let DependencyKind::IndexOnRelation { definition, .. } =
                                        &edge.kind
                                    {
                                        edge.referenced == alter.id
                                            && edge.dependent.name == idx_name
                                            && definition
                                                .key_column_names()
                                                .iter()
                                                .any(|c| c == name)
                                    } else {
                                        false
                                    }
                                })
                            });
                        pk_uses_col || idx_uses_col
                    }
                    _ => false,
                };
                if !downgrades {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: alter.id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Operation removes or downgrades the replica identity on published table '{}', which breaks subsequent UPDATE/DELETE operations (SQLSTATE 55000).",
                        alter.id
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, alter.id)),
                    sql: None,
                }]
            }
            Mutation::DropIndex(drop) => {
                let mut out = Vec::new();
                for idx_id in &drop.ids {
                    for (tid, rel) in &pre.relations {
                        if tid.schema == idx_id.schema
                            && rel.replica_identity.as_deref()
                                == Some(format!("USING INDEX {}", idx_id.name).as_str())
                        {
                            let pubs = table_publications(state, pre, tid);
                            if pubs.iter().any(|p| {
                                publication_publishes_op(p, "update")
                                    || publication_publishes_op(p, "delete")
                            }) {
                                out.push(Violation {
                                    source_range: None,
                                    rule_id: Self::ID,
                                    object_kind: ObjectKind::Index,
                                    object_name: idx_id.to_string(),
                                    tier: ViolationTier::Tier1,
                                    reason: format!(
                                        "Dropping index '{}' invalidates the REPLICA IDENTITY on published table '{}'.",
                                        idx_id, tid
                                    ),
                                    recipe: Self::RECIPE,
                                    dedup_key: Some(format!("{}_{}_{}", Self::ID, tid, idx_id)),
                                    sql: None,
                                });
                            }
                        }
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }
}

// ============================================================================
// 3. replicated-table-breaking-ddl
// ============================================================================
pub(crate) struct ReplicatedTableBreakingDdlRule;

impl ReplicatedTableBreakingDdlRule {
    const ID: &'static str = "replicated-table-breaking-ddl";
    const RECIPE: &'static str = "Coordinate DDL on replicated tables with subscribers first (add nullable/defaulted columns on subscribers before publisher, and avoid renaming/dropping replicated tables or columns without refreshing subscriptions).";

    fn column_is_replicated(
        state: &AnalysisState,
        pubs: &[&PublicationState],
        table_id: &ObjectId,
        col: &str,
    ) -> bool {
        let resolved = state.local.graph.resolve_rename(table_id);
        let current_schema = state.creation_schema().unwrap_or("public");
        pubs.iter().any(|p| match &p.scope {
            PublicationScope::AllTables { .. } => true,
            PublicationScope::Explicit(objects) => objects.iter().any(|obj| match obj {
                PublicationObjectFact::Table {
                    name,
                    only,
                    columns,
                    ..
                } if table_matches_pub_object(state, name, *only, resolved) => columns
                    .as_ref()
                    .is_none_or(|cols| cols.iter().any(|c| c == col)),
                PublicationObjectFact::SchemaTables { schema, .. } => &resolved.schema == schema,
                PublicationObjectFact::CurrentSchemaShorthand => resolved.schema == current_schema,
                _ => false,
            }),
        })
    }
}

impl Rule for ReplicatedTableBreakingDdlRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let pre = context.pre_state();
        let state = context.state();
        match context.mutation() {
            Mutation::Rename(rename) => {
                let pubs = table_publications(state, pre, &rename.old_id);
                if pubs.is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: rename.old_id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Renaming or moving published table '{}' to '{}' breaks logical replication subscriber relation mapping.",
                        rename.old_id, rename.new_id
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, rename.old_id)),
                    sql: None,
                }]
            }
            Mutation::AlterTable(alter) => {
                let pubs = table_publications(state, pre, &alter.id);
                if pubs.is_empty() {
                    return Vec::new();
                }
                match &alter.action {
                    AlterTableActionMutation::AddColumn {
                        name,
                        not_null,
                        default,
                        generation,
                        ..
                    } => {
                        let is_gen_stored = matches!(generation, ColumnGeneration::GeneratedStored);
                        let is_gen_virtual =
                            matches!(generation, ColumnGeneration::GeneratedVirtual);
                        if is_gen_virtual {
                            return Vec::new();
                        }
                        if is_gen_stored
                            && !pubs
                                .iter()
                                .any(|p| publication_publishes_generated_stored(p))
                        {
                            return Vec::new();
                        }
                        if *not_null
                            && default.is_none()
                            && Self::column_is_replicated(state, &pubs, &alter.id, name)
                        {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, name),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Adding NOT NULL column '{}' without a DEFAULT on published table '{}' breaks logical replication apply on subscribers (SQLSTATE 23502).",
                                    name, alter.id
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, name)),
                                sql: None,
                            }]
                        } else {
                            Vec::new()
                        }
                    }
                    AlterTableActionMutation::RenameColumn { from, to } => {
                        if Self::column_is_replicated(state, &pubs, &alter.id, from) {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, from),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Renaming replicated column '{}.{}' to '{}' breaks logical replication subscriber column matching.",
                                    alter.id, from, to
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, from)),
                                sql: None,
                            }]
                        } else {
                            Vec::new()
                        }
                    }
                    AlterTableActionMutation::DropColumn { name, .. } => {
                        if Self::column_is_replicated(state, &pubs, &alter.id, name) {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, name),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping replicated column '{}.{}' can break logical replication subscribers until subscriptions are refreshed.",
                                    alter.id, name
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, name)),
                                sql: None,
                            }]
                        } else {
                            Vec::new()
                        }
                    }
                    AlterTableActionMutation::SetType { column, .. } => {
                        if Self::column_is_replicated(state, &pubs, &alter.id, column) {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, column),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Changing type of replicated column '{}.{}' can cause subscriber apply failures (SQLSTATE 22P02) if subscriber types are not updated first.",
                                    alter.id, column
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, column)),
                                sql: None,
                            }]
                        } else {
                            Vec::new()
                        }
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }
}

// ============================================================================
// 4. publication-row-filter-eviction
// ============================================================================
pub(crate) struct PublicationRowFilterEvictionRule;

impl PublicationRowFilterEvictionRule {
    const ID: &'static str = "publication-row-filter-eviction";
    const RECIPE: &'static str = "Update or recreate the publication's row filter / column list before dropping the column so PostgreSQL neither rejects with 2BP01 nor silently evicts the table under CASCADE.";
}

impl Rule for PublicationRowFilterEvictionRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        matches!(
            transition.mutation(),
            Mutation::AlterTable(alter)
                if matches!(alter.action, AlterTableActionMutation::DropColumn { .. })
        )
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn not_evaluated_cause(&self, context: &RuleContext<'_>) -> Option<EvidenceCode> {
        let Mutation::AlterTable(alter) = context.mutation() else {
            return None;
        };
        if !matches!(alter.action, AlterTableActionMutation::DropColumn { .. }) {
            return None;
        }
        let state = context.state();
        if !state.baseline_is_available() {
            return None;
        }
        if state.pg_version().conservative_num() < 150_000 {
            return None;
        }
        if (state.capability_bits & CAPABILITY_PUB_REL_COLUMNS) == 0
            && table_is_in_explicit_publication(state, context.pre_state(), &alter.id)
        {
            return Some(EvidenceCode::CatalogCoverageIncomplete);
        }
        None
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let AlterTableActionMutation::DropColumn { name, cascade, .. } = &alter.action else {
            return Vec::new();
        };
        let state = context.state();
        let resolved_table = state.local.graph.resolve_rename(&alter.id);
        let mut matching_pubs: Vec<String> = state
            .local
            .publication_rel_columns
            .iter()
            .filter(|((_, tid), cols)| {
                state.local.graph.resolve_rename(tid) == resolved_table && cols.contains(name)
            })
            .map(|((pub_name, _), _)| pub_name.clone())
            .collect();
        // Also check pre_state explicit publications in case publication_rel_columns was not hydrated
        for pub_state in context.pre_state().publications.values() {
            if let PublicationScope::Explicit(objects) = &pub_state.scope {
                for obj in objects {
                    if let PublicationObjectFact::Table {
                        name: tbl_name,
                        columns,
                        row_filter,
                        ..
                    } = obj
                        && state.resolve_relation_id(tbl_name) == *resolved_table
                    {
                        let in_cols = columns
                            .as_ref()
                            .is_some_and(|cols| cols.iter().any(|c| c == name));
                        let in_rf = row_filter.as_ref().is_some_and(|rf| {
                            row_filter_columns(rf, &resolved_table.name).contains(name)
                        });
                        if (in_cols || in_rf) && !matching_pubs.contains(&pub_state.name) {
                            matching_pubs.push(pub_state.name.clone());
                        }
                    }
                }
            }
        }
        if matching_pubs.is_empty() {
            return Vec::new();
        }
        matching_pubs.sort();
        let pub_list = matching_pubs.join(", ");
        let reason = if *cascade {
            format!(
                "Dropping column '{}.{}' with CASCADE silently evicts table '{}' from publication(s): {}.",
                alter.id, name, alter.id, pub_list
            )
        } else {
            format!(
                "Dropping column '{}.{}' is blocked (SQLSTATE 2BP01) because publication(s) {} depend on it via a row filter or column list.",
                alter.id, name, pub_list
            )
        };
        vec![Violation {
            source_range: None,
            rule_id: Self::ID,
            object_kind: ObjectKind::Table,
            object_name: format!("{}.{}", alter.id, name),
            tier: ViolationTier::Tier1,
            reason,
            recipe: Self::RECIPE,
            dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, name)),
            sql: None,
        }]
    }
}

// ============================================================================
// 5. replica-identity-column-mismatch
// ============================================================================
pub(crate) struct ReplicaIdentityColumnMismatchRule;

impl ReplicaIdentityColumnMismatchRule {
    const ID: &'static str = "replica-identity-column-mismatch";
    const RECIPE: &'static str = "Ensure every REPLICA IDENTITY column is included in the publication's column list and every publication row-filter column is part of the table's REPLICA IDENTITY.";

    fn check_ri_cols_against_pub_object(
        pub_name: &str,
        table_id: &ObjectId,
        ri_cols: &BTreeSet<String>,
        columns: Option<&[String]>,
        row_filter: Option<&PublicationRowFilter>,
        out: &mut Vec<Violation>,
    ) {
        if let Some(pub_cols) = columns {
            let pub_col_set: BTreeSet<&str> = pub_cols.iter().map(String::as_str).collect();
            let missing: Vec<&String> = ri_cols
                .iter()
                .filter(|c| !pub_col_set.contains(c.as_str()))
                .collect();
            if !missing.is_empty() {
                out.push(Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: table_id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Publication '{}' column list on '{}' omits REPLICA IDENTITY column(s) ({}), which PostgreSQL rejects (SQLSTATE 42P10).",
                        pub_name,
                        table_id,
                        missing.into_iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_cols_{}_{}", Self::ID, pub_name, table_id)),
                    sql: None,
                });
            }
        }
        if let Some(rf) = row_filter {
            let rf_cols = row_filter_columns(rf, &table_id.name);
            let uncovered: Vec<&String> =
                rf_cols.iter().filter(|c| !ri_cols.contains(*c)).collect();
            if !uncovered.is_empty() {
                out.push(Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: table_id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Publication '{}' row filter on '{}' references column(s) ({}) outside its REPLICA IDENTITY (SQLSTATE 42P10).",
                        pub_name,
                        table_id,
                        uncovered.into_iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_rf_{}_{}", Self::ID, pub_name, table_id)),
                    sql: None,
                });
            }
        }
    }

    fn check_table_object(
        state: &AnalysisState,
        pre_state: &PreState,
        pub_name: &str,
        pub_state: Option<&PublicationState>,
        obj: &PublicationObjectFact,
        out: &mut Vec<Violation>,
    ) {
        let PublicationObjectFact::Table {
            name,
            columns,
            row_filter,
            ..
        } = obj
        else {
            return;
        };
        if let Some(ps) = pub_state
            && !publication_publishes_op(ps, "update")
            && !publication_publishes_op(ps, "delete")
        {
            return;
        }
        let table_id = state.resolve_relation_id(name);
        let Some(rel) = pre_state.relations.get(&table_id) else {
            return;
        };
        let Some(ri_cols) = effective_replica_identity_columns(pre_state, &table_id, rel) else {
            // REPLICA IDENTITY FULL covers all columns
            return;
        };
        Self::check_ri_cols_against_pub_object(
            pub_name,
            &table_id,
            &ri_cols,
            columns.as_deref(),
            row_filter.as_ref(),
            out,
        );
    }
}

impl Rule for ReplicaIdentityColumnMismatchRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let state = context.state();
        if state.pg_version().conservative_num() < 150_000 {
            return Vec::new();
        }
        let pre = context.pre_state();
        let mut out = Vec::new();
        match context.mutation() {
            Mutation::CreatePublication(p) => {
                if let PublicationScope::Explicit(objects) = &p.scope {
                    let publishes_ud =
                        p.params
                            .iter()
                            .find(|f| f.name == "publish")
                            .is_none_or(|f| {
                                f.value.as_deref().unwrap_or("").split(',').any(|op| {
                                    let op = op.trim();
                                    op.eq_ignore_ascii_case("update")
                                        || op.eq_ignore_ascii_case("delete")
                                })
                            });
                    if publishes_ud {
                        for obj in objects {
                            Self::check_table_object(state, pre, &p.name, None, obj, &mut out);
                        }
                    }
                }
            }
            Mutation::AlterPublication(p) => {
                let pub_state = pre.publications.get(&p.name);
                match &p.action {
                    AlterPublicationActionFact::AddObjects(objects) => {
                        for obj in objects {
                            Self::check_table_object(state, pre, &p.name, pub_state, obj, &mut out);
                        }
                    }
                    AlterPublicationActionFact::SetObjects(PublicationScope::Explicit(objects)) => {
                        for obj in objects {
                            Self::check_table_object(state, pre, &p.name, pub_state, obj, &mut out);
                        }
                    }
                    _ => {}
                }
            }
            Mutation::AlterTable(alter) => {
                let Some(rel) = pre.relations.get(&alter.id) else {
                    return out;
                };
                let new_ri_cols: Option<BTreeSet<String>> = match &alter.action {
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::UsingIndex(idx_id),
                    } => {
                        let mut cols = BTreeSet::new();
                        for edge in &pre.indexes {
                            if let DependencyKind::IndexOnRelation { definition, .. } = &edge.kind
                                && edge.referenced == alter.id
                                && edge.dependent == *idx_id
                            {
                                for k in definition.key_column_names() {
                                    cols.insert(k);
                                }
                                break;
                            }
                        }
                        Some(cols)
                    }
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Default,
                    } => {
                        let mut cols = BTreeSet::new();
                        for ((tid, _), constraint) in &pre.constraints {
                            if tid == &alter.id && constraint.kind == ConstraintKind::PrimaryKey {
                                if let Some(ref backing) = constraint.backing_index {
                                    for edge in &pre.indexes {
                                        if let DependencyKind::IndexOnRelation {
                                            definition, ..
                                        } = &edge.kind
                                            && edge.referenced == alter.id
                                            && edge.dependent == *backing
                                        {
                                            for k in definition.key_column_names() {
                                                cols.insert(k);
                                            }
                                        }
                                    }
                                }
                                break;
                            }
                        }
                        Some(cols)
                    }
                    AlterTableActionMutation::AddPrimaryKeyConstraint {
                        columns,
                        using_index,
                        ..
                    } if matches!(
                        rel.replica_identity.as_deref(),
                        None | Some("d") | Some("DEFAULT")
                    ) =>
                    {
                        let mut cols: BTreeSet<String> = columns.iter().cloned().collect();
                        if cols.is_empty()
                            && let Some(idx_id) = using_index
                        {
                            for edge in &pre.indexes {
                                if let DependencyKind::IndexOnRelation { definition, .. } =
                                    &edge.kind
                                    && edge.referenced == alter.id
                                    && edge.dependent == *idx_id
                                {
                                    for k in definition.key_column_names() {
                                        cols.insert(k);
                                    }
                                    break;
                                }
                            }
                        }
                        Some(cols)
                    }
                    _ => None,
                };
                if let Some(ri_cols) = new_ri_cols {
                    let resolved = state.local.graph.resolve_rename(&alter.id);
                    for pub_state in table_publications(state, pre, &alter.id) {
                        if !publication_publishes_op(pub_state, "update")
                            && !publication_publishes_op(pub_state, "delete")
                        {
                            continue;
                        }
                        if let PublicationScope::Explicit(objects) = &pub_state.scope {
                            for obj in objects {
                                if let PublicationObjectFact::Table {
                                    name,
                                    only,
                                    columns,
                                    row_filter,
                                    ..
                                } = obj
                                    && table_matches_pub_object(state, name, *only, resolved)
                                {
                                    Self::check_ri_cols_against_pub_object(
                                        &pub_state.name,
                                        &alter.id,
                                        &ri_cols,
                                        columns.as_deref(),
                                        row_filter.as_ref(),
                                        &mut out,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        out
    }
}

// ============================================================================
// 6. unbounded-replica-identity-full
// ============================================================================
pub(crate) struct UnboundedReplicaIdentityFullRule;

impl UnboundedReplicaIdentityFullRule {
    const ID: &'static str = "unbounded-replica-identity-full";
    const RECIPE: &'static str = "Prefer `REPLICA IDENTITY DEFAULT` (with a primary key) or `REPLICA IDENTITY USING INDEX <idx>` instead of `FULL` on large tables to avoid full-tuple WAL amplification and subscriber sequential scans.";
}

impl Rule for UnboundedReplicaIdentityFullRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let AlterTableActionMutation::SetReplicaIdentity {
            option: ReplicaIdentityMutation::Full,
        } = &alter.action
        else {
            return Vec::new();
        };
        let Some(rel) = context.pre_state().relations.get(&alter.id) else {
            return Vec::new();
        };
        if rel.kind != RelationKind::Table || rel.persistence != Persistence::Permanent {
            return Vec::new();
        }
        let rows = rel.estimated_rows.unwrap_or(0);
        let t1 = context.config().rule_tier1_threshold(Self::ID);
        let t2 = context.config().rule_tier2_threshold(Self::ID);
        let tier = if rows >= t1 {
            ViolationTier::Tier1
        } else if rows >= t2 {
            ViolationTier::Tier2
        } else {
            ViolationTier::Tier3
        };
        vec![Violation {
            source_range: None,
            rule_id: Self::ID,
            object_kind: ObjectKind::Table,
            object_name: alter.id.to_string(),
            tier,
            reason: format!(
                "Setting REPLICA IDENTITY FULL on table '{}' (~{} rows) logs entire before-images (including TOAST) to WAL and can force sequential scans on logical replication subscribers.",
                alter.id, rows
            ),
            recipe: Self::RECIPE,
            dedup_key: Some(format!("{}_{}", Self::ID, alter.id)),
            sql: None,
        }]
    }
}

// ============================================================================
// 7. concurrent-subscription-in-transaction
// ============================================================================
pub(crate) struct ConcurrentSubscriptionInTransactionRule;

impl ConcurrentSubscriptionInTransactionRule {
    const ID: &'static str = "concurrent-subscription-in-transaction";
    const RECIPE: &'static str = "Run subscription slot creation, publication refresh, failover/two_phase changes, and slot-backed DROP SUBSCRIPTION outside of a BEGIN/COMMIT transaction block.";
}

impl Rule for ConcurrentSubscriptionInTransactionRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        matches!(
            transition.mutation(),
            Mutation::CreateSubscription(_)
                | Mutation::AlterSubscription(_)
                | Mutation::DropSubscription(_)
        )
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        TRANSACTION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let state = context.state();
        if !state.in_transaction() {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateSubscription(s) => {
                let params = s.params.as_deref();
                let connects = sub_bool_opt(params, "connect") != Some(false);
                let creates_slot = sub_bool_opt(params, "create_slot") != Some(false);
                let slot_none = sub_str_opt(params, "slot_name")
                    .is_some_and(|v| v.eq_ignore_ascii_case("none"));
                if connects && creates_slot && !slot_none {
                    let sub_name = s.name.as_deref().unwrap_or("unnamed_sub");
                    vec![Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Unknown,
                        object_name: sub_name.to_string(),
                        tier: ViolationTier::Tier1,
                        reason: format!(
                            "CREATE SUBSCRIPTION '{}' with slot creation cannot run inside a transaction block (SQLSTATE 25001).",
                            sub_name
                        ),
                        recipe: Self::RECIPE,
                        dedup_key: Some(format!("{}_create_{}", Self::ID, sub_name)),
                        sql: None,
                    }]
                } else {
                    Vec::new()
                }
            }
            Mutation::AlterSubscription(s) => {
                let forbidden = match &s.action {
                    AlterSubscriptionActionFact::RefreshPublication(_) => true,
                    AlterSubscriptionActionFact::Publications { params, .. } => {
                        sub_bool_opt(Some(params), "refresh") != Some(false)
                    }
                    AlterSubscriptionActionFact::SetOptions(opts) => opts.iter().any(|o| {
                        o.name.eq_ignore_ascii_case("failover")
                            || (o.name.eq_ignore_ascii_case("two_phase")
                                && o.value
                                    .as_deref()
                                    .is_some_and(|v| v.eq_ignore_ascii_case("false") || v == "off"))
                    }),
                    _ => false,
                };
                if forbidden {
                    vec![Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Unknown,
                        object_name: s.name.clone(),
                        tier: ViolationTier::Tier1,
                        reason: format!(
                            "ALTER SUBSCRIPTION '{}' cannot refresh publications or alter slot/two_phase/failover inside a transaction block (SQLSTATE 25001).",
                            s.name
                        ),
                        recipe: Self::RECIPE,
                        dedup_key: Some(format!("{}_alter_{}", Self::ID, s.name)),
                        sql: None,
                    }]
                } else {
                    Vec::new()
                }
            }
            Mutation::DropSubscription(s) => {
                let has_slot = context
                    .pre_state()
                    .subscriptions
                    .get(&s.name)
                    .is_some_and(|sub| sub.slot_name.is_some());
                if has_slot {
                    vec![Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Unknown,
                        object_name: s.name.clone(),
                        tier: ViolationTier::Tier1,
                        reason: format!(
                            "DROP SUBSCRIPTION '{}' with an associated replication slot cannot run inside a transaction block (SQLSTATE 25001).",
                            s.name
                        ),
                        recipe: Self::RECIPE,
                        dedup_key: Some(format!("{}_drop_{}", Self::ID, s.name)),
                        sql: None,
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
}

// ============================================================================
// 8. subscription-uncoordinated-teardown
// ============================================================================
pub(crate) struct SubscriptionUncoordinatedTeardownRule;

impl SubscriptionUncoordinatedTeardownRule {
    const ID: &'static str = "subscription-uncoordinated-teardown";
    const RECIPE: &'static str = "Drop or alter downstream subscriptions / logical replication slots before dropping the upstream publication.";
}

impl Rule for SubscriptionUncoordinatedTeardownRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn not_evaluated_cause(&self, context: &RuleContext<'_>) -> Option<EvidenceCode> {
        let Mutation::DropPublication(p) = context.mutation() else {
            return None;
        };
        let state = context.state();
        if !state.baseline_is_available() {
            return None;
        }
        let has_local_sub = context
            .pre_state()
            .subscriptions
            .values()
            .any(|sub| p.names.iter().any(|n| sub.publications.contains(n)));
        if !has_local_sub && (state.capability_bits & CAPABILITY_LOGICAL_SLOTS) == 0 {
            return Some(EvidenceCode::CatalogCoverageIncomplete);
        }
        None
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::DropPublication(p) = context.mutation() else {
            return Vec::new();
        };
        let state = context.state();
        let pre = context.pre_state();
        let mut out = Vec::new();
        let has_logical_slots = !state.logical_replication_slots.is_empty();
        for pub_name in &p.names {
            let local_subs: Vec<&str> = pre
                .subscriptions
                .values()
                .filter(|sub| sub.publications.contains(pub_name))
                .map(|sub| sub.name.as_str())
                .collect();
            if !local_subs.is_empty() || has_logical_slots {
                let mut detail_parts = Vec::new();
                if !local_subs.is_empty() {
                    detail_parts.push(format!("local subscription(s): {}", local_subs.join(", ")));
                }
                if has_logical_slots {
                    let slot_names: Vec<&str> = state
                        .logical_replication_slots
                        .iter()
                        .map(|s| s.slot_name.as_str())
                        .collect();
                    detail_parts.push(format!(
                        "active/present logical slot(s): {}",
                        slot_names.join(", ")
                    ));
                }
                out.push(Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Publication,
                    object_name: pub_name.clone(),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Dropping publication '{}' while {} exist can break downstream CDC/logical replication consumers.",
                        pub_name,
                        detail_parts.join(" and ")
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, pub_name)),
                    sql: None,
                });
            }
        }
        out
    }
}

// ============================================================================
// 9. unreplicated-sequence-warning
// ============================================================================
pub(crate) struct UnreplicatedSequenceWarningRule;

impl UnreplicatedSequenceWarningRule {
    const ID: &'static str = "unreplicated-sequence-warning";
    const RECIPE: &'static str = "PostgreSQL (< 19) does not replicate sequence state over logical replication. Plan explicit `setval()` / sequence synchronization during cutover.";

    fn table_has_owned_sequence(pre: &PreState, table_id: &ObjectId) -> bool {
        pre.sequences.values().any(|seq| {
            seq.owned_by
                .as_ref()
                .is_some_and(|(tid, _)| tid == table_id)
        }) || pre
            .relations
            .get(table_id)
            .is_some_and(|rel| !rel.identity_columns.is_empty())
    }
}

impl Rule for UnreplicatedSequenceWarningRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        Self::RECIPE
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let state = context.state();
        if state.pg_version().conservative_num() >= 190_000 {
            return Vec::new();
        }
        let pre = context.pre_state();
        match context.mutation() {
            Mutation::AlterTable(alter) => {
                let AlterTableActionMutation::AddColumn {
                    name,
                    ty,
                    identity_sequence,
                    ..
                } = &alter.action
                else {
                    return Vec::new();
                };
                let is_serial = ty.as_deref().is_some_and(|t| {
                    matches!(
                        t.trim().to_ascii_lowercase().as_str(),
                        "serial" | "serial4" | "bigserial" | "serial8" | "smallserial" | "serial2"
                    )
                });
                if !is_serial && identity_sequence.is_none() {
                    return Vec::new();
                }
                if table_publications(state, pre, &alter.id).is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: format!("{}.{}", alter.id, name),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Sequence backing '{}.{}' on published table '{}' is not synchronized by PostgreSQL logical replication.",
                        alter.id, name, alter.id
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, name)),
                    sql: None,
                }]
            }
            Mutation::CreatePublication(p) => {
                let PublicationScope::Explicit(objects) = &p.scope else {
                    return Vec::new();
                };
                let mut out = Vec::new();
                for obj in objects {
                    if let PublicationObjectFact::Table { name, .. } = obj {
                        let table_id = state.resolve_relation_id(name);
                        if Self::table_has_owned_sequence(pre, &table_id) {
                            out.push(Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: table_id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Published table '{}' has SERIAL/IDENTITY sequences whose values are not synchronized by PostgreSQL logical replication.",
                                    table_id
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}_{}", Self::ID, p.name, table_id)),
                                sql: None,
                            });
                        }
                    }
                }
                out
            }
            Mutation::AlterPublication(p) => {
                let objects = match &p.action {
                    AlterPublicationActionFact::AddObjects(objs) => objs.as_slice(),
                    AlterPublicationActionFact::SetObjects(PublicationScope::Explicit(objs)) => {
                        objs.as_slice()
                    }
                    _ => return Vec::new(),
                };
                let mut out = Vec::new();
                for obj in objects {
                    if let PublicationObjectFact::Table { name, .. } = obj {
                        let table_id = state.resolve_relation_id(name);
                        if Self::table_has_owned_sequence(pre, &table_id) {
                            out.push(Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: table_id.to_string(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Published table '{}' has SERIAL/IDENTITY sequences whose values are not synchronized by PostgreSQL logical replication.",
                                    table_id
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}_{}", Self::ID, p.name, table_id)),
                                sql: None,
                            });
                        }
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::_internal::analysis::facts::{
        AttributeFact, ConnectionTarget, PublicationObjectFact, PublicationRowFilter,
        PublicationScope,
    };
    use crate::_internal::analysis::state::{AnalysisState, Confidence};
    use crate::_internal::ast::identifiers::{Ident, ObjectId, QualifiedName};
    use crate::_internal::db::cache::{
        CAPABILITY_LOGICAL_SLOTS, CAPABILITY_PUB_REL_COLUMNS, CAPABILITY_SERVER_TIMEZONE, DbCache,
        IndexCache, InheritanceCache, LogicalReplicationSlotCache,
    };
    use crate::_internal::engine::engine::SafeMigrateEngine;
    use crate::_internal::model::column::Column;
    use crate::_internal::model::constraint::{ConstraintKind, ConstraintState};
    use crate::_internal::model::index::{IndexDefinition, IndexKey};
    use crate::_internal::model::relation::{Persistence, RelationKind, RelationState};
    use crate::_internal::model::replication::{PublicationState, SubscriptionState};
    use crate::_internal::report::violations::ViolationTier;
    use crate::api::config::Config;

    fn qname(schema: Option<&str>, name: &str) -> QualifiedName {
        QualifiedName {
            schema: schema.map(|s| Ident::new(s, false)),
            name: Ident::new(name, false),
        }
    }

    fn base_v12_4_cache() -> DbCache {
        let mut cache = DbCache::new();
        cache.pg_version_num = Some(170_000);
        cache.search_path = vec!["public".to_string()];
        cache.capability_bits =
            CAPABILITY_PUB_REL_COLUMNS | CAPABILITY_LOGICAL_SLOTS | CAPABILITY_SERVER_TIMEZONE;
        cache
    }

    fn make_table(schema: &str, name: &str, cols: &[(&str, &str)], rows: u64) -> RelationState {
        let mut rel = RelationState::new(
            ObjectId::new(schema, name),
            ObjectId::new("", "postgres"),
            1,
            Some(rows),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        );
        rel.columns = cols
            .iter()
            .map(|(cname, ty)| {
                Column::migration_created((*cname).to_string(), Some((*ty).to_string()), true, None)
            })
            .collect();
        rel
    }

    fn make_index(schema: &str, idx_name: &str, table_name: &str, cols: &[&str]) -> IndexCache {
        IndexCache {
            index_id: ObjectId::new(schema, idx_name),
            table_id: ObjectId::new(schema, table_name),
            definition: IndexDefinition::new(cols.iter().map(|c| IndexKey::column(*c)).collect()),
            dependency_columns: cols.iter().map(|c| (*c).to_string()).collect(),
            dependency_columns_known: true,
            is_immediate: true,
        }
    }

    #[test]
    fn e2e_publication_missing_replica_identity_and_partition_inheritance() {
        let mut cache = base_v12_4_cache();
        let mut parent = make_table(
            "public",
            "events",
            &[("id", "bigint"), ("payload", "text")],
            100,
        );
        parent.partition_type = Some("range".to_string());
        let child = make_table(
            "public",
            "events_2026",
            &[("id", "bigint"), ("payload", "text")],
            100,
        );
        cache.relations.insert(parent.id.clone(), parent);
        cache.relations.insert(child.id.clone(), child);
        cache.inheritances.push(InheritanceCache {
            parent: ObjectId::new("public", "events"),
            child: ObjectId::new("public", "events_2026"),
            sequence: 1,
            is_partition: true,
            detach_pending: false,
        });
        cache.publications.insert(
            "pub_events".to_string(),
            PublicationState {
                name: "pub_events".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "events"),
                    only: false,
                    include_partitions: true,
                    columns: None,
                    row_filter: None,
                }]),
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert, update, delete".to_string()),
                }],
                generation: 1,
            },
        );

        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "UPDATE public.events_2026 SET payload = 'x' WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "publication-missing-replica-identity"
                    && v.tier == ViolationTier::Tier1),
            "expected publication-missing-replica-identity on child partition, got: {violations:?}"
        );

        // With REPLICA IDENTITY FULL, the violation disappears
        let mut cache_full = base_v12_4_cache();
        let mut t = make_table("public", "t_full", &[("id", "bigint"), ("v", "text")], 10);
        t.replica_identity = Some("FULL".to_string());
        cache_full.relations.insert(t.id.clone(), t);
        cache_full.publications.insert(
            "pub_all".to_string(),
            PublicationState {
                name: "pub_all".to_string(),
                owner: None,
                scope: PublicationScope::AllTables { except: vec![] },
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert, update, delete".to_string()),
                }],
                generation: 1,
            },
        );
        let mut state_full = AnalysisState::new(cache_full);
        let v_full = engine
            .analyze(
                "UPDATE public.t_full SET v = 'ok' WHERE id = 1;",
                &mut state_full,
            )
            .unwrap();
        assert!(
            !v_full
                .iter()
                .any(|v| v.rule_id == "publication-missing-replica-identity"),
            "did not expect violation with FULL replica identity: {v_full:?}"
        );
    }

    #[test]
    fn e2e_current_schema_shorthand_respects_search_path() {
        let mut cache = base_v12_4_cache();
        cache.schemas.insert(
            "analytics".to_string(),
            crate::_internal::model::schema::SchemaState {
                name: "analytics".to_string(),
                owner: ObjectId::new("", "postgres"),
                generation: 1,
            },
        );
        cache.search_path = vec!["analytics".to_string()];
        let t = make_table(
            "analytics",
            "clicks",
            &[("id", "bigint"), ("v", "text")],
            10,
        );
        cache.relations.insert(t.id.clone(), t);
        cache.publications.insert(
            "pub_cur".to_string(),
            PublicationState {
                name: "pub_cur".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![
                    PublicationObjectFact::CurrentSchemaShorthand,
                ]),
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert, update, delete".to_string()),
                }],
                generation: 1,
            },
        );
        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "UPDATE analytics.clicks SET v = 'y' WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "publication-missing-replica-identity"),
            "expected CurrentSchemaShorthand to match analytics schema: {violations:?}"
        );
    }

    #[test]
    fn e2e_ban_replica_identity_downgrade_and_drop_index_schema_isolation() {
        let mut cache = base_v12_4_cache();
        let mut t = make_table("public", "orders", &[("id", "bigint")], 100);
        t.replica_identity = Some("USING INDEX orders_id_uidx".to_string());
        cache.relations.insert(t.id.clone(), t);
        cache
            .indexes
            .push(make_index("public", "orders_id_uidx", "orders", &["id"]));
        let other_t = make_table("archive", "orders", &[("id", "bigint")], 100);
        cache.relations.insert(other_t.id.clone(), other_t);
        cache
            .indexes
            .push(make_index("archive", "orders_id_uidx", "orders", &["id"]));
        cache.publications.insert(
            "pub_orders".to_string(),
            PublicationState {
                name: "pub_orders".to_string(),
                owner: None,
                scope: PublicationScope::AllTables { except: vec![] },
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert, update, delete".to_string()),
                }],
                generation: 1,
            },
        );

        let engine = SafeMigrateEngine::new(Config::default());

        // Dropping archive.orders_id_uidx must NOT flag public.orders
        let mut state_other = AnalysisState::new(cache.clone());
        let v_other = engine
            .analyze("DROP INDEX archive.orders_id_uidx;", &mut state_other)
            .unwrap();
        assert!(
            !v_other
                .iter()
                .any(|v| v.rule_id == "ban-replica-identity-downgrade"),
            "archive index drop should not flag public.orders: {v_other:?}"
        );

        // Dropping public.orders_id_uidx MUST flag public.orders
        let mut state_pub = AnalysisState::new(cache.clone());
        let v_pub = engine
            .analyze("DROP INDEX public.orders_id_uidx;", &mut state_pub)
            .unwrap();
        assert!(
            v_pub
                .iter()
                .any(|v| v.rule_id == "ban-replica-identity-downgrade"
                    && v.tier == ViolationTier::Tier1),
            "expected ban-replica-identity-downgrade on DropIndex: {v_pub:?}"
        );

        // REPLICA IDENTITY NOTHING MUST flag
        let mut state_nothing = AnalysisState::new(cache);
        let v_nothing = engine
            .analyze(
                "ALTER TABLE public.orders REPLICA IDENTITY NOTHING;",
                &mut state_nothing,
            )
            .unwrap();
        assert!(
            v_nothing
                .iter()
                .any(|v| v.rule_id == "ban-replica-identity-downgrade"),
            "expected ban-replica-identity-downgrade on NOTHING: {v_nothing:?}"
        );
    }

    #[test]
    fn e2e_replicated_table_breaking_ddl_and_virtual_generated_skip() {
        let mut cache = base_v12_4_cache();
        cache.pg_version_num = Some(180_000);
        let t = make_table(
            "public",
            "users",
            &[("id", "bigint"), ("email", "text")],
            100,
        );
        cache.relations.insert(t.id.clone(), t);
        cache.publications.insert(
            "pub_users".to_string(),
            PublicationState {
                name: "pub_users".to_string(),
                owner: None,
                scope: PublicationScope::AllTables { except: vec![] },
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert, update, delete".to_string()),
                }],
                generation: 1,
            },
        );
        let engine = SafeMigrateEngine::new(Config::default());

        let mut s1 = AnalysisState::new(cache.clone());
        let v1 = engine
            .analyze("ALTER TABLE public.users RENAME TO accounts;", &mut s1)
            .unwrap();
        assert!(
            v1.iter()
                .any(|v| v.rule_id == "replicated-table-breaking-ddl"
                    && v.tier == ViolationTier::Tier1),
            "{v1:?}"
        );

        let mut s2 = AnalysisState::new(cache.clone());
        let v2 = engine
            .analyze(
                "ALTER TABLE public.users ADD COLUMN org_id bigint NOT NULL;",
                &mut s2,
            )
            .unwrap();
        assert!(
            v2.iter()
                .any(|v| v.rule_id == "replicated-table-breaking-ddl"
                    && v.tier == ViolationTier::Tier1),
            "{v2:?}"
        );

        let mut s3 = AnalysisState::new(cache);
        let v3 = engine
            .analyze(
                "ALTER TABLE public.users ADD COLUMN id_double bigint GENERATED ALWAYS AS (id * 2) VIRTUAL;",
                &mut s3,
            )
            .unwrap();
        assert!(
            !v3.iter()
                .any(|v| v.rule_id == "replicated-table-breaking-ddl"),
            "PG 18 VIRTUAL generated column should not be flagged: {v3:?}"
        );
    }

    #[test]
    fn e2e_publication_row_filter_eviction_and_v12_3_capability_degradation() {
        let mut cache = base_v12_4_cache();
        let t = make_table(
            "public",
            "orders",
            &[("id", "bigint"), ("status", "text")],
            100,
        );
        cache.relations.insert(t.id.clone(), t);
        cache.publications.insert(
            "pub_orders".to_string(),
            PublicationState {
                name: "pub_orders".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "orders"),
                    only: false,
                    include_partitions: true,
                    columns: None,
                    row_filter: Some(PublicationRowFilter::CatalogSql(
                        "status <> 'archived'".to_string(),
                    )),
                }]),
                params: vec![],
                generation: 1,
            },
        );
        cache.publication_rel_columns.insert(
            ("pub_orders".to_string(), ObjectId::new("public", "orders")),
            ["status".to_string()].into_iter().collect(),
        );

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s_restrict = AnalysisState::new(cache.clone());
        let v_restrict = engine
            .analyze(
                "ALTER TABLE public.orders DROP COLUMN status;",
                &mut s_restrict,
            )
            .unwrap();
        assert!(
            v_restrict
                .iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"
                    && v.reason.contains("2BP01")),
            "{v_restrict:?}"
        );

        let mut s_cascade = AnalysisState::new(cache.clone());
        let v_cascade = engine
            .analyze(
                "ALTER TABLE public.orders DROP COLUMN status CASCADE;",
                &mut s_cascade,
            )
            .unwrap();
        assert!(
            v_cascade
                .iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"
                    && v.reason.contains("CASCADE")),
            "{v_cascade:?}"
        );

        // V12.3 degraded cache (missing CAPABILITY_PUB_REL_COLUMNS)
        let mut v12_3_cache = cache;
        v12_3_cache.capability_bits &= !CAPABILITY_PUB_REL_COLUMNS;
        v12_3_cache.publication_rel_columns.clear();
        if let Some(PublicationScope::Explicit(objs)) = v12_3_cache
            .publications
            .get_mut("pub_orders")
            .map(|p| &mut p.scope)
            && let Some(PublicationObjectFact::Table { row_filter, .. }) = objs.get_mut(0)
        {
            *row_filter = None;
        }
        let mut s_degraded = AnalysisState::new(v12_3_cache);
        let _ = engine
            .analyze(
                "ALTER TABLE public.orders DROP COLUMN status;",
                &mut s_degraded,
            )
            .unwrap();
        assert!(
            s_degraded
                .not_evaluated()
                .iter()
                .any(|ne| ne.rule_id == "publication-row-filter-eviction"),
            "expected not_evaluated when CAPABILITY_PUB_REL_COLUMNS is absent: {:?}",
            s_degraded.not_evaluated()
        );
    }

    #[test]
    fn e2e_replica_identity_column_mismatch_create_pub_and_alter_table() {
        let mut cache = base_v12_4_cache();
        let mut t = make_table(
            "public",
            "items",
            &[
                ("id", "bigint"),
                ("tenant_id", "bigint"),
                ("secret", "text"),
            ],
            100,
        );
        t.replica_identity = Some("DEFAULT".to_string());
        cache.relations.insert(t.id.clone(), t);
        cache.constraints.push(ConstraintState {
            table_id: ObjectId::new("public", "items"),
            name: "items_pkey".to_string(),
            kind: ConstraintKind::PrimaryKey,
            validated: true,
            definition: None,
            backing_index: Some(ObjectId::new("public", "items_pkey")),
        });
        cache.indexes.push(make_index(
            "public",
            "items_pkey",
            "items",
            &["id", "tenant_id"],
        ));
        cache.indexes.push(make_index(
            "public",
            "items_secret_uidx",
            "items",
            &["secret"],
        ));

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s1 = AnalysisState::new(cache.clone());
        let v1 = engine
            .analyze(
                "CREATE PUBLICATION pub_items FOR TABLE public.items (id) WHERE (secret <> '');",
                &mut s1,
            )
            .unwrap();
        let mismatch_count = v1
            .iter()
            .filter(|v| v.rule_id == "replica-identity-column-mismatch")
            .count();
        assert_eq!(
            mismatch_count, 2,
            "expected both col-list and row-filter mismatches: {v1:?}"
        );

        // Existing publication with column list (id, tenant_id); changing REPLICA IDENTITY to items_secret_uidx must flag
        cache.publications.insert(
            "pub_existing".to_string(),
            PublicationState {
                name: "pub_existing".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "items"),
                    only: false,
                    include_partitions: true,
                    columns: Some(vec!["id".to_string(), "tenant_id".to_string()]),
                    row_filter: None,
                }]),
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert, update, delete".to_string()),
                }],
                generation: 1,
            },
        );
        let mut s2 = AnalysisState::new(cache);
        let v2 = engine
            .analyze(
                "ALTER TABLE public.items REPLICA IDENTITY USING INDEX items_secret_uidx;",
                &mut s2,
            )
            .unwrap();
        assert!(
            v2.iter()
                .any(|v| v.rule_id == "replica-identity-column-mismatch"),
            "expected mismatch when changing REPLICA IDENTITY on already-published table: {v2:?}"
        );
    }

    #[test]
    fn e2e_unbounded_replica_identity_full_thresholds() {
        let mut cache = base_v12_4_cache();
        let big = make_table("public", "big_events", &[("id", "bigint")], 250_000);
        cache.relations.insert(big.id.clone(), big);
        let engine = SafeMigrateEngine::new(Config::default());
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "ALTER TABLE public.big_events REPLICA IDENTITY FULL;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "unbounded-replica-identity-full"
                    && v.tier == ViolationTier::Tier1),
            "{violations:?}"
        );
    }

    #[test]
    fn e2e_concurrent_subscription_in_transaction_and_uncoordinated_teardown() {
        let mut cache = base_v12_4_cache();
        cache.subscriptions.insert(
            "sub_downstream".to_string(),
            SubscriptionState {
                name: "sub_downstream".to_string(),
                owner: None,
                connection: ConnectionTarget::Literal(Some("host=upstream".to_string())),
                publications: vec!["pub_up".to_string()],
                params: None,
                enabled: true,
                slot_name: Some("sub_downstream".to_string()),
                generation: 1,
            },
        );
        cache.publications.insert(
            "pub_up".to_string(),
            PublicationState {
                name: "pub_up".to_string(),
                owner: None,
                scope: PublicationScope::AllTables { except: vec![] },
                params: vec![],
                generation: 1,
            },
        );
        cache
            .logical_replication_slots
            .push(LogicalReplicationSlotCache {
                slot_name: "cdc_slot".to_string(),
                plugin: "pgoutput".to_string(),
                slot_type: "logical".to_string(),
                database: Some("app".to_string()),
                temporary: false,
                active: true,
                restart_lsn: None,
                confirmed_flush_lsn: None,
            });

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s1 = AnalysisState::new(cache.clone());
        let v1 = engine
            .analyze(
                "BEGIN; CREATE SUBSCRIPTION sub_new CONNECTION 'host=a' PUBLICATION p; ROLLBACK;",
                &mut s1,
            )
            .unwrap();
        assert!(
            v1.iter()
                .any(|v| v.rule_id == "concurrent-subscription-in-transaction"
                    && v.tier == ViolationTier::Tier1),
            "{v1:?}"
        );

        let mut s2 = AnalysisState::new(cache.clone());
        let v2 = engine.analyze("DROP PUBLICATION pub_up;", &mut s2).unwrap();
        assert!(
            v2.iter()
                .any(|v| v.rule_id == "subscription-uncoordinated-teardown"
                    && v.tier == ViolationTier::Tier2),
            "{v2:?}"
        );

        // Capability degradation when CAPABILITY_LOGICAL_SLOTS is missing and no local sub matches
        let mut v12_3_cache = cache;
        v12_3_cache.capability_bits &= !CAPABILITY_LOGICAL_SLOTS;
        v12_3_cache.logical_replication_slots.clear();
        v12_3_cache.subscriptions.clear();
        let mut s3 = AnalysisState::new(v12_3_cache);
        let _ = engine.analyze("DROP PUBLICATION pub_up;", &mut s3).unwrap();
        assert!(
            s3.not_evaluated()
                .iter()
                .any(|ne| ne.rule_id == "subscription-uncoordinated-teardown"),
            "expected not_evaluated when CAPABILITY_LOGICAL_SLOTS is absent: {:?}",
            s3.not_evaluated()
        );
    }

    #[test]
    fn e2e_unreplicated_sequence_warning_pg17_vs_pg19() {
        let mut cache = base_v12_4_cache();
        let t = make_table("public", "invoices", &[("id", "bigint")], 100);
        cache.relations.insert(t.id.clone(), t);
        cache.publications.insert(
            "pub_inv".to_string(),
            PublicationState {
                name: "pub_inv".to_string(),
                owner: None,
                scope: PublicationScope::AllTables { except: vec![] },
                params: vec![],
                generation: 1,
            },
        );
        let engine = SafeMigrateEngine::new(Config::default());
        let mut s_pg17 = AnalysisState::new(cache.clone());
        let v17 = engine
            .analyze(
                "ALTER TABLE public.invoices ADD COLUMN seq_no bigserial;",
                &mut s_pg17,
            )
            .unwrap();
        assert!(
            v17.iter()
                .any(|v| v.rule_id == "unreplicated-sequence-warning"
                    && v.tier == ViolationTier::Tier2),
            "{v17:?}"
        );

        let mut pg19_cache = cache;
        pg19_cache.pg_version_num = Some(190_000);
        let mut s_pg19 = AnalysisState::new(pg19_cache);
        let v19 = engine
            .analyze(
                "ALTER TABLE public.invoices ADD COLUMN seq_no bigserial;",
                &mut s_pg19,
            )
            .unwrap();
        assert!(
            !v19.iter()
                .any(|v| v.rule_id == "unreplicated-sequence-warning"),
            "PG 19+ replicates sequences, should not warn: {v19:?}"
        );
    }

    #[test]
    fn e2e_f005_utc_timezone_avoids_false_type_change_rewrite() {
        let mut cache_utc = base_v12_4_cache();
        cache_utc.server_timezone_is_utc = Some(true);
        let t = make_table(
            "public",
            "logs",
            &[
                ("id", "bigint"),
                ("created_at", "timestamp without time zone"),
            ],
            200_000,
        );
        cache_utc.relations.insert(t.id.clone(), t);

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s_utc = AnalysisState::new(cache_utc.clone());
        let v_utc = engine
            .analyze(
                "ALTER TABLE public.logs ALTER COLUMN created_at TYPE timestamptz;",
                &mut s_utc,
            )
            .unwrap();
        assert!(
            !v_utc.iter().any(|v| v.rule_id == "type-change-rewrite"),
            "UTC baseline should not flag timestamp->timestamptz rewrite: {v_utc:?}"
        );
        assert_eq!(s_utc.local.confidence, Confidence::Exact);

        let mut cache_non_utc = cache_utc;
        cache_non_utc.server_timezone_is_utc = Some(false);
        let mut s_non_utc = AnalysisState::new(cache_non_utc);
        let v_non_utc = engine
            .analyze(
                "ALTER TABLE public.logs ALTER COLUMN created_at TYPE timestamptz;",
                &mut s_non_utc,
            )
            .unwrap();
        assert!(
            v_non_utc.iter().any(|v| v.rule_id == "type-change-rewrite"),
            "non-UTC baseline must flag timestamp->timestamptz rewrite: {v_non_utc:?}"
        );
    }
}
