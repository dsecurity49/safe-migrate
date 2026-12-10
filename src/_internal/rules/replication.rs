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
use std::collections::{BTreeSet, HashSet};

fn is_replicated_table_candidate(rel: &RelationState) -> bool {
    rel.kind == RelationKind::Table && rel.persistence == Persistence::Permanent
}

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

fn publication_publishes_via_partition_root(publication: &PublicationState) -> bool {
    publication.params.iter().any(|p| {
        p.name == "publish_via_partition_root"
            && matches!(
                p.value
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                None | Some("true") | Some("on") | Some("1") | Some("yes")
            )
    })
}

fn table_matches_pub_object(
    state: &AnalysisState,
    pub_table_name: &crate::_internal::ast::identifiers::QualifiedName,
    only: bool,
    include_partitions: bool,
    pubviaroot: bool,
    resolved_target: &ObjectId,
) -> bool {
    let pub_table_id = state.resolve_relation_id(pub_table_name);
    let pub_table = state.local.graph.resolve_rename(&pub_table_id);
    if pub_table == resolved_target {
        return true;
    }
    if (!only || include_partitions || pubviaroot)
        && state
            .local
            .graph
            .partition_descendants(pub_table)
            .iter()
            .any(|desc| state.local.graph.resolve_rename(desc) == resolved_target)
    {
        return true;
    }
    !only
        && state
            .inherited_descendants(pub_table)
            .iter()
            .any(|desc| state.local.graph.resolve_rename(desc) == resolved_target)
}

fn partition_ancestors(state: &AnalysisState, table_id: &ObjectId) -> Vec<ObjectId> {
    let mut ancestors = Vec::new();
    let mut current = state.local.graph.resolve_rename(table_id).clone();
    let mut seen = HashSet::from([current.clone()]);
    while let Some(parent) = state.local.graph.edges().iter().find_map(|edge| {
        if matches!(edge.kind, DependencyKind::PartitionOf)
            && state.local.graph.resolve_rename(&edge.dependent) == &current
        {
            Some(state.local.graph.resolve_rename(&edge.referenced).clone())
        } else {
            None
        }
    }) {
        if !seen.insert(parent.clone()) {
            break;
        }
        ancestors.push(parent.clone());
        current = parent;
    }
    ancestors
}

fn except_matches_table(
    except: &[String],
    resolved: &ObjectId,
    ancestors: &[ObjectId],
    current_schema: &str,
) -> bool {
    let matches_one = |tid: &ObjectId, entry: &str| -> bool {
        if let Some((sch, tbl)) = entry.split_once('.') {
            tid.schema == sch.trim_matches('"') && tid.name == tbl.trim_matches('"')
        } else {
            tid.schema == current_schema && tid.name == entry.trim_matches('"')
        }
    };
    except.iter().any(|entry| {
        matches_one(resolved, entry) || ancestors.iter().any(|anc| matches_one(anc, entry))
    })
}

fn publication_includes_table(
    state: &AnalysisState,
    publication: &PublicationState,
    table_id: &ObjectId,
) -> bool {
    let resolved = state.local.graph.resolve_rename(table_id);
    let current_schema = state.creation_schema().unwrap_or("public");
    let pubviaroot = publication_publishes_via_partition_root(publication);
    let ancestors = partition_ancestors(state, resolved);
    match &publication.scope {
        PublicationScope::AllTables { except } => {
            !except_matches_table(except, resolved, &ancestors, current_schema)
        }
        PublicationScope::Explicit(objects) => objects.iter().any(|obj| match obj {
            PublicationObjectFact::Table {
                name,
                only,
                include_partitions,
                ..
            } => table_matches_pub_object(
                state,
                name,
                *only,
                *include_partitions,
                pubviaroot,
                resolved,
            ),
            PublicationObjectFact::SchemaTables { schema, .. } => {
                &resolved.schema == schema || ancestors.iter().any(|a| &a.schema == schema)
            }
            PublicationObjectFact::CurrentSchemaShorthand => {
                resolved.schema == current_schema
                    || ancestors.iter().any(|a| a.schema == current_schema)
            }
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

fn table_is_subscribed_locally(state: &AnalysisState, table_id: &ObjectId) -> bool {
    let resolved = state.local.graph.resolve_rename(table_id);
    state.subscription_relations.values().any(|rels| {
        rels.iter()
            .any(|r| state.local.graph.resolve_rename(&r.relation) == resolved)
    })
}

fn table_is_in_explicit_publication(
    state: &AnalysisState,
    pre_state: &PreState,
    table_id: &ObjectId,
) -> bool {
    let resolved = state.local.graph.resolve_rename(table_id);
    let mut targets = HashSet::from([resolved.clone()]);
    targets.extend(state.local.graph.partition_descendants(resolved));
    pre_state
        .publications
        .values()
        .any(|pub_state| match &pub_state.scope {
            PublicationScope::Explicit(objects) => objects.iter().any(|obj| match obj {
                PublicationObjectFact::Table { name, .. } => {
                    let pub_tid = state.resolve_relation_id(name);
                    targets.contains(state.local.graph.resolve_rename(&pub_tid))
                }
                _ => false,
            }),
            PublicationScope::AllTables { .. } => false,
        })
}

fn pk_columns_for_table(
    state: &AnalysisState,
    pre_state: &PreState,
    table_id: &ObjectId,
) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    for ((tid, _), constraint) in &pre_state.constraints {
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
            if cols.is_empty() {
                for edge in state.local.graph.edges() {
                    if state.local.graph.resolve_rename(&edge.dependent) == table_id
                        && let DependencyKind::ConstraintOnRelation {
                            is_primary: true,
                            columns,
                            ..
                        } = &edge.kind
                    {
                        for c in columns {
                            cols.insert(c.clone());
                        }
                    }
                }
            }
            return cols;
        }
    }
    cols
}

fn effective_replica_identity_columns(
    state: &AnalysisState,
    pre_state: &PreState,
    table_id: &ObjectId,
    rel: &RelationState,
) -> Option<BTreeSet<String>> {
    match rel.replica_identity.as_deref() {
        Some("f") | Some("FULL") => None,
        Some("n") | Some("NOTHING") | Some("i") | Some("INDEX") | Some("USING INDEX") => {
            Some(BTreeSet::new())
        }
        Some(s) if s.starts_with("USING INDEX ") => {
            let idx_name = s.trim_start_matches("USING INDEX ").trim();
            let mut cols = BTreeSet::new();
            for edge in &pre_state.indexes {
                if let DependencyKind::IndexOnRelation {
                    definition,
                    is_immediate,
                    ..
                } = &edge.kind
                    && edge.referenced == *table_id
                    && edge.dependent.name == idx_name
                    && definition.is_usable()
                    && *is_immediate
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
            Some(pk_columns_for_table(state, pre_state, table_id))
        }
        _ => Some(BTreeSet::new()),
    }
}

fn has_valid_replica_identity(
    state: &AnalysisState,
    pre_state: &PreState,
    table_id: &ObjectId,
    rel: &RelationState,
) -> bool {
    match effective_replica_identity_columns(state, pre_state, table_id, rel) {
        None => true,
        Some(cols) => !cols.is_empty(),
    }
}

fn collect_expr_ir_columns(ir: &ExprIr, table_name: &str, out: &mut BTreeSet<String>) {
    match ir {
        ExprIr::ColumnRef(c) => {
            out.insert(c.clone());
        }
        ExprIr::FunctionCall { name, args } if name == "<field>" => {
            match args.as_slice() {
                [ExprIr::ColumnRef(lhs), ExprIr::Literal(rhs)] => {
                    if lhs == table_name {
                        out.insert(rhs.clone());
                    } else {
                        // Composite column field access `(col).field` depends on `col`.
                        out.insert(lhs.clone());
                    }
                }
                [base, ..] => collect_expr_ir_columns(base, table_name, out),
                [] => {}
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

fn constraint_backs_replica_identity(
    pre: &PreState,
    table_id: &ObjectId,
    rel: &RelationState,
    constraint_name: &str,
) -> bool {
    let Some(constraint) = pre
        .constraints
        .get(&(table_id.clone(), constraint_name.to_string()))
    else {
        return false;
    };
    let is_default_ri = matches!(
        rel.replica_identity.as_deref(),
        None | Some("d") | Some("DEFAULT")
    );
    if is_default_ri && constraint.kind == ConstraintKind::PrimaryKey {
        return true;
    }
    if matches!(
        constraint.kind,
        ConstraintKind::PrimaryKey | ConstraintKind::Unique
    ) && let Some(ri_idx_name) = rel
        .replica_identity
        .as_deref()
        .and_then(|s| s.strip_prefix("USING INDEX "))
    {
        return constraint
            .backing_index
            .as_ref()
            .is_some_and(|bi| bi.schema == table_id.schema && bi.name == ri_idx_name.trim());
    }
    false
}

// ============================================================================
// 1. publication-missing-replica-identity
// ============================================================================
pub(crate) struct PublicationMissingReplicaIdentityRule;

impl PublicationMissingReplicaIdentityRule {
    const ID: &'static str = "publication-missing-replica-identity";
    const RECIPE: &'static str = "Add a PRIMARY KEY or set `ALTER TABLE ... REPLICA IDENTITY USING INDEX <unique_idx>` (or `FULL` on small tables) before running UPDATE, DELETE, or MERGE on a published table.";

    fn check_publication_scope(
        state: &AnalysisState,
        pre: &PreState,
        pub_name: &str,
        scope: &PublicationScope,
    ) -> Vec<Violation> {
        let mut tables = UnreplicatedSequenceWarningRule::collect_scope_tables(state, pre, scope);
        let mut expanded = Vec::new();
        for tid in tables.drain(..) {
            if let Some(rel) = pre.relations.get(&tid) {
                if rel.partition_type.is_some() {
                    for child in state.local.graph.partition_descendants(&tid) {
                        if pre.relations.get(&child).is_some_and(|c| {
                            is_replicated_table_candidate(c) && c.partition_type.is_none()
                        }) {
                            expanded.push(child);
                        }
                    }
                } else if is_replicated_table_candidate(rel) {
                    expanded.push(tid);
                }
            }
        }
        expanded.sort_by(|a, b| a.cmp_identity(b));
        expanded.dedup();
        let mut out = Vec::new();
        for tid in expanded {
            let Some(rel) = pre.relations.get(&tid) else {
                continue;
            };
            if !has_valid_replica_identity(state, pre, &tid, rel) {
                out.push(Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: tid.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Publication '{}' includes table '{}' for UPDATE/DELETE without a usable replica identity (SQLSTATE 55000).",
                        pub_name, tid
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}_{}", Self::ID, pub_name, tid)),
                    sql: None,
                });
            }
        }
        out
    }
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
        let pre = context.pre_state();
        let state = context.state();
        match context.mutation() {
            Mutation::CreateTable(ct) => {
                if ct.persistence
                    != crate::_internal::analysis::mutations::PersistenceMutation::Permanent
                    || ct.partition_by.is_some()
                {
                    return Vec::new();
                }
                let has_pk = ct.table_constraints.iter().any(|c| {
                    matches!(
                        c,
                        crate::_internal::analysis::facts::TableConstraintFact::PrimaryKey { .. }
                    )
                }) || ct.columns.iter().any(|c| c.is_primary_key)
                    || state
                        .local
                        .constraints
                        .iter()
                        .any(|((tid, _), c)| tid == &ct.id && c.kind == ConstraintKind::PrimaryKey);
                if has_pk {
                    return Vec::new();
                }
                let pubs = table_publications(state, pre, &ct.id);
                if !pubs.iter().any(|p| {
                    publication_publishes_op(p, "update") || publication_publishes_op(p, "delete")
                }) {
                    return Vec::new();
                }
                return vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: ct.id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Newly created table '{}' is covered by a publication publishing UPDATE/DELETE but has no PRIMARY KEY or REPLICA IDENTITY (SQLSTATE 55000).",
                        ct.id
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, ct.id)),
                    sql: None,
                }];
            }
            Mutation::AlterTable(alter) => {
                let target_tid = match &alter.action {
                    AlterTableActionMutation::AttachPartition { child, .. } => child,
                    AlterTableActionMutation::SetPersistence {
                        persistence: Persistence::Permanent,
                    } => &alter.id,
                    _ => return Vec::new(),
                };
                let Some(rel) = pre.relations.get(target_tid) else {
                    return Vec::new();
                };
                if rel.kind != RelationKind::Table || rel.partition_type.is_some() {
                    return Vec::new();
                }
                if has_valid_replica_identity(state, pre, target_tid, rel) {
                    return Vec::new();
                }
                let check_pub_tid = match &alter.action {
                    AlterTableActionMutation::AttachPartition { .. } => &alter.id,
                    _ => target_tid,
                };
                let pubs = table_publications(state, pre, check_pub_tid);
                if !pubs.iter().any(|p| {
                    publication_publishes_op(p, "update") || publication_publishes_op(p, "delete")
                }) {
                    return Vec::new();
                }
                return vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: target_tid.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Table '{}' enters a publication publishing UPDATE/DELETE without a usable replica identity (SQLSTATE 55000).",
                        target_tid
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, target_tid)),
                    sql: None,
                }];
            }
            Mutation::CreatePublication(p) => {
                let publishes_ud = p
                    .params
                    .iter()
                    .find(|f| f.name == "publish")
                    .is_none_or(|f| {
                        f.value.as_deref().unwrap_or("").split(',').any(|op| {
                            let op = op.trim();
                            op.eq_ignore_ascii_case("update") || op.eq_ignore_ascii_case("delete")
                        })
                    });
                if !publishes_ud {
                    return Vec::new();
                }
                return Self::check_publication_scope(state, pre, &p.name, &p.scope);
            }
            Mutation::AlterPublication(p) => {
                let pub_state = pre.publications.get(&p.name);
                match &p.action {
                    AlterPublicationActionFact::AddObjects(objs) => {
                        if pub_state.is_some_and(|ps| {
                            !publication_publishes_op(ps, "update")
                                && !publication_publishes_op(ps, "delete")
                        }) {
                            return Vec::new();
                        }
                        return Self::check_publication_scope(
                            state,
                            pre,
                            &p.name,
                            &PublicationScope::Explicit(objs.clone()),
                        );
                    }
                    AlterPublicationActionFact::SetObjects(scope) => {
                        if pub_state.is_some_and(|ps| {
                            !publication_publishes_op(ps, "update")
                                && !publication_publishes_op(ps, "delete")
                        }) {
                            return Vec::new();
                        }
                        return Self::check_publication_scope(state, pre, &p.name, scope);
                    }
                    AlterPublicationActionFact::SetOptions(options) => {
                        let enables_ud =
                            options
                                .iter()
                                .find(|o| o.name == "publish")
                                .is_some_and(|o| {
                                    o.value.as_deref().unwrap_or("").split(',').any(|op| {
                                        let op = op.trim();
                                        op.eq_ignore_ascii_case("update")
                                            || op.eq_ignore_ascii_case("delete")
                                    })
                                });
                        if enables_ud && let Some(ps) = pub_state {
                            return Self::check_publication_scope(state, pre, &p.name, &ps.scope);
                        }
                        return Vec::new();
                    }
                    _ => return Vec::new(),
                }
            }
            Mutation::Dml(_) => {}
            _ => return Vec::new(),
        }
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
        let state = context.state();
        let Some(rel) = pre.relations.get(&dml.target_id) else {
            return Vec::new();
        };
        if !is_replicated_table_candidate(rel) {
            return Vec::new();
        }

        let candidate_ids: Vec<ObjectId> = if rel.partition_type.is_some() {
            state
                .local
                .graph
                .partition_descendants(&dml.target_id)
                .into_iter()
                .filter(|child_id| {
                    pre.relations.get(child_id).is_some_and(|child_rel| {
                        is_replicated_table_candidate(child_rel)
                            && child_rel.partition_type.is_none()
                    })
                })
                .collect()
        } else {
            vec![dml.target_id.clone()]
        };

        let mut out = Vec::new();
        for tid in candidate_ids {
            let Some(target_rel) = pre.relations.get(&tid) else {
                continue;
            };
            if has_valid_replica_identity(state, pre, &tid, target_rel) {
                continue;
            }
            let pubs = table_publications(state, pre, &tid);
            let pub_update =
                performs_update && pubs.iter().any(|p| publication_publishes_op(p, "update"));
            let pub_delete =
                performs_delete && pubs.iter().any(|p| publication_publishes_op(p, "delete"));
            if !pub_update && !pub_delete {
                continue;
            }
            out.push(Violation {
                source_range: None,
                rule_id: Self::ID,
                object_kind: ObjectKind::Table,
                object_name: tid.to_string(),
                tier: ViolationTier::Tier1,
                reason: format!(
                    "Published table '{}' has no usable replica identity for UPDATE/DELETE (SQLSTATE 55000).",
                    tid
                ),
                recipe: Self::RECIPE,
                dedup_key: Some(format!("{}_{}", Self::ID, tid)),
                sql: None,
            });
        }
        out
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
                if !is_replicated_table_candidate(rel) {
                    return Vec::new();
                }

                if let AlterTableActionMutation::DropConstraint { name, .. } = &alter.action {
                    let targets: Vec<ObjectId> = if rel.partition_type.is_some() {
                        let leaves: Vec<ObjectId> = state
                            .local
                            .graph
                            .partition_descendants(&alter.id)
                            .into_iter()
                            .filter(|c| {
                                pre.relations
                                    .get(c)
                                    .is_some_and(|r| r.partition_type.is_none())
                            })
                            .collect();
                        if leaves.is_empty() {
                            vec![alter.id.clone()]
                        } else {
                            leaves
                        }
                    } else {
                        vec![alter.id.clone()]
                    };
                    let parent_constraint = pre.constraints.get(&(alter.id.clone(), name.clone()));
                    let parent_cols: Option<Vec<String>> =
                        state.local.graph.edges().iter().find_map(|e| {
                            if state.local.graph.resolve_rename(&e.dependent) == &alter.id
                                && let DependencyKind::ConstraintOnRelation {
                                    constraint_name,
                                    columns,
                                    ..
                                } = &e.kind
                                && constraint_name == name
                            {
                                Some(columns.clone())
                            } else {
                                None
                            }
                        });
                    let mut out = Vec::new();
                    for tid in targets {
                        let Some(target_rel) = pre.relations.get(&tid) else {
                            continue;
                        };
                        if !is_replicated_table_candidate(target_rel) {
                            continue;
                        }
                        let pubs = table_publications(state, pre, &tid);
                        if !pubs.iter().any(|p| {
                            publication_publishes_op(p, "update")
                                || publication_publishes_op(p, "delete")
                        }) {
                            continue;
                        }
                        let leaf_unique_backed = tid != alter.id
                            && parent_constraint.is_some_and(|pc| pc.kind == ConstraintKind::Unique)
                            && target_rel.replica_identity.as_deref().is_some_and(|ri| {
                                ri.strip_prefix("USING INDEX ").is_some_and(|idx_name| {
                                    pre.constraints.iter().any(|((ctid, cname), c)| {
                                        ctid == &tid
                                            && c.kind == ConstraintKind::Unique
                                            && c.backing_index
                                                .as_ref()
                                                .is_some_and(|bi| bi.name == idx_name)
                                            && parent_cols.as_ref().is_some_and(|pcols| {
                                                state.local.graph.edges().iter().any(|e| {
                                                    state.local.graph.resolve_rename(&e.dependent) == &tid
                                                        && matches!(
                                                            &e.kind,
                                                            DependencyKind::ConstraintOnRelation {
                                                                constraint_name,
                                                                columns,
                                                                ..
                                                            } if constraint_name == cname && columns == pcols
                                                        )
                                                })
                                            })
                                    })
                                })
                            });
                        let broken = constraint_backs_replica_identity(pre, &tid, target_rel, name)
                            || (tid != alter.id
                                && parent_constraint
                                    .is_some_and(|pc| pc.kind == ConstraintKind::PrimaryKey)
                                && matches!(
                                    target_rel.replica_identity.as_deref(),
                                    None | Some("d") | Some("DEFAULT")
                                ))
                            || leaf_unique_backed;
                        if broken {
                            out.push(Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: tid.to_string(),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Dropping constraint '{}' removes or downgrades the replica identity on published table '{}', which breaks subsequent UPDATE/DELETE operations (SQLSTATE 55000).",
                                    name, tid
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_{}", Self::ID, tid)),
                                sql: None,
                            });
                        }
                    }
                    return out;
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
                    AlterTableActionMutation::DropColumn { name, .. } => {
                        let mut check_targets = vec![alter.id.clone()];
                        if rel.partition_type.is_some() {
                            check_targets
                                .extend(state.local.graph.partition_descendants(&alter.id));
                        }
                        check_targets.iter().any(|tid| {
                            let Some(trel) = pre.relations.get(tid) else {
                                return false;
                            };
                            let is_default_ri = matches!(
                                trel.replica_identity.as_deref(),
                                None | Some("d") | Some("DEFAULT")
                            );
                            let pk_uses_col = is_default_ri
                                && effective_replica_identity_columns(state, pre, tid, trel)
                                    .is_some_and(|cols| cols.contains(name));
                            let idx_uses_col = trel
                                .replica_identity
                                .as_deref()
                                .and_then(|s| s.strip_prefix("USING INDEX "))
                                .is_some_and(|idx_name| {
                                    pre.indexes.iter().any(|edge| {
                                        if let DependencyKind::IndexOnRelation {
                                            definition, ..
                                        } = &edge.kind
                                        {
                                            edge.referenced == *tid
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
                        })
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
                let mut all_dropped_idxs: Vec<ObjectId> = drop.ids.clone();
                let mut seen_idxs: HashSet<ObjectId> = drop.ids.iter().cloned().collect();
                let mut changed = true;
                while changed {
                    changed = false;
                    for edge in state.local.graph.edges() {
                        if matches!(edge.kind, DependencyKind::IndexPartitionOf)
                            && seen_idxs.contains(&edge.referenced)
                            && seen_idxs.insert(edge.dependent.clone())
                        {
                            all_dropped_idxs.push(edge.dependent.clone());
                            changed = true;
                        }
                    }
                }
                for idx_id in &all_dropped_idxs {
                    for (tid, rel) in &pre.relations {
                        if is_replicated_table_candidate(rel)
                            && tid.schema == idx_id.schema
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
    const RECIPE: &'static str = "Coordinate DDL on replicated tables with subscribers first (add new columns on subscribers before publisher, and avoid renaming/moving/dropping replicated tables or columns without refreshing subscriptions).";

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
                    include_partitions,
                    columns,
                    ..
                } if table_matches_pub_object(
                    state,
                    name,
                    *only,
                    *include_partitions,
                    publication_publishes_via_partition_root(p),
                    resolved,
                ) =>
                {
                    columns
                        .as_ref()
                        .is_none_or(|cols| cols.iter().any(|c| c == col))
                }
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
            Mutation::DropTable(drop) => {
                let mut out = Vec::new();
                for tid in &drop.ids {
                    let Some(rel) = pre.relations.get(tid) else {
                        continue;
                    };
                    if !is_replicated_table_candidate(rel) || rel.generation > 0 {
                        continue;
                    }
                    let pubs = table_publications(state, pre, tid);
                    let subscribed = table_is_subscribed_locally(state, tid);
                    if pubs.is_empty() && !subscribed {
                        continue;
                    }
                    out.push(Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Table,
                        object_name: tid.to_string(),
                        tier: ViolationTier::Tier1,
                        reason: format!(
                            "Dropping replicated table '{}' breaks logical replication subscribers unless coordinated with publication/subscription updates.",
                            tid
                        ),
                        recipe: Self::RECIPE,
                        dedup_key: Some(format!("{}_drop_{}", Self::ID, tid)),
                        sql: None,
                    });
                }
                out
            }
            Mutation::Truncate(trunc) => {
                let mut out = Vec::new();
                for target in &trunc.targets {
                    let Some(rel) = pre.relations.get(&target.id) else {
                        continue;
                    };
                    if !is_replicated_table_candidate(rel) || rel.generation > 0 {
                        continue;
                    }
                    let pubs = table_publications(state, pre, &target.id);
                    if pubs.iter().any(|p| publication_publishes_op(p, "truncate")) {
                        out.push(Violation {
                            source_range: None,
                            rule_id: Self::ID,
                            object_kind: ObjectKind::Table,
                            object_name: target.id.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "TRUNCATE on published table '{}' replicates TRUNCATE to logical replication subscribers (which fails if subscribers have un-truncated FK dependents).",
                                target.id
                            ),
                            recipe: Self::RECIPE,
                            dedup_key: Some(format!("{}_truncate_{}", Self::ID, target.id)),
                            sql: None,
                        });
                    }
                }
                out
            }
            Mutation::Rename(rename) => {
                let Some(rel) = pre.relations.get(&rename.old_id) else {
                    return Vec::new();
                };
                if !is_replicated_table_candidate(rel) {
                    return Vec::new();
                }
                let pubs = table_publications(state, pre, &rename.old_id);
                let subscribed = table_is_subscribed_locally(state, &rename.old_id);
                if pubs.is_empty() && !subscribed {
                    return Vec::new();
                }
                if rel.generation > 0
                    && !subscribed
                    && !table_is_in_explicit_publication(state, pre, &rename.old_id)
                {
                    return Vec::new();
                }
                if !subscribed {
                    let is_leaf = !partition_ancestors(state, &rename.old_id).is_empty();
                    let is_partitioned_parent = rel.partition_type.is_some();
                    if is_leaf
                        && pubs
                            .iter()
                            .all(|p| publication_publishes_via_partition_root(p))
                    {
                        return Vec::new();
                    }
                    if is_partitioned_parent
                        && pubs
                            .iter()
                            .all(|p| !publication_publishes_via_partition_root(p))
                    {
                        return Vec::new();
                    }
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: rename.old_id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Renaming or moving replicated table '{}' to '{}' breaks logical replication subscriber relation mapping.",
                        rename.old_id, rename.new_id
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, rename.old_id)),
                    sql: None,
                }]
            }
            Mutation::AlterTable(alter) => {
                let Some(rel) = pre.relations.get(&alter.id) else {
                    return Vec::new();
                };
                if !is_replicated_table_candidate(rel) {
                    return Vec::new();
                }
                let pubs = table_publications(state, pre, &alter.id);
                let subscribed = table_is_subscribed_locally(state, &alter.id);
                if pubs.is_empty() && !subscribed {
                    return Vec::new();
                }
                if rel.generation > 0
                    && !subscribed
                    && !table_is_in_explicit_publication(state, pre, &alter.id)
                {
                    return Vec::new();
                }
                let existing_col_is_unreplicated_generated = |col_name: &str| -> bool {
                    rel.columns
                        .iter()
                        .find(|c| c.name == col_name)
                        .is_some_and(|c| {
                            c.generated == Some(true)
                                && (state.pg_version().conservative_num() < 180_000
                                    || !pubs.iter().any(|p| {
                                        publication_publishes_generated_stored(p)
                                            && Self::column_is_replicated(
                                                state,
                                                &[p],
                                                &alter.id,
                                                col_name,
                                            )
                                    }))
                        })
                };
                match &alter.action {
                    AlterTableActionMutation::AttachPartition { child, .. }
                    | AlterTableActionMutation::DetachPartition { child, .. } => {
                        vec![Violation {
                            source_range: None,
                            rule_id: Self::ID,
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Attaching or detaching partition '{}' on published table '{}' changes logical replication partition topology; coordinate with subscribers and refresh publications.",
                                child, alter.id
                            ),
                            recipe: Self::RECIPE,
                            dedup_key: Some(format!("{}_part_{}_{}", Self::ID, alter.id, child)),
                            sql: None,
                        }]
                    }
                    AlterTableActionMutation::AddColumn {
                        name, generation, ..
                    } => {
                        if pubs.is_empty() {
                            return Vec::new();
                        }
                        if matches!(generation, ColumnGeneration::GeneratedVirtual) {
                            return Vec::new();
                        }
                        let is_replicated =
                            if matches!(generation, ColumnGeneration::GeneratedStored) {
                                state.pg_version().conservative_num() >= 180_000
                                    && pubs.iter().any(|p| {
                                        publication_publishes_generated_stored(p)
                                            && Self::column_is_replicated(
                                                state,
                                                &[p],
                                                &alter.id,
                                                name,
                                            )
                                    })
                            } else {
                                Self::column_is_replicated(state, &pubs, &alter.id, name)
                            };
                        if is_replicated {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, name),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Adding replicated column '{}' on published table '{}' stalls logical replication subscribers with missing replicated column (SQLSTATE 55000) unless added to subscribers first.",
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
                        if !subscribed && existing_col_is_unreplicated_generated(from) {
                            return Vec::new();
                        }
                        if subscribed || Self::column_is_replicated(state, &pubs, &alter.id, from) {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, from),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Renaming replicated column '{}.{}' to '{}' breaks logical replication subscriber column matching (SQLSTATE 55000).",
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
                        if !subscribed && existing_col_is_unreplicated_generated(name) {
                            return Vec::new();
                        }
                        if subscribed || Self::column_is_replicated(state, &pubs, &alter.id, name) {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, name),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Dropping replicated column '{}.{}' can break logical replication subscribers (SQLSTATE 23502 if NOT NULL without default on subscriber).",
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
                        if !subscribed && existing_col_is_unreplicated_generated(column) {
                            return Vec::new();
                        }
                        if subscribed || Self::column_is_replicated(state, &pubs, &alter.id, column)
                        {
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, column),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Changing type of replicated column '{}.{}' can cause subscriber apply failures (SQLSTATE 22P02/22003) if subscriber types are not updated first.",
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
                if transition.pre_state().relations.contains_key(&alter.id)
                    && matches!(
                        alter.action,
                        AlterTableActionMutation::DropColumn { .. }
                            | AlterTableActionMutation::SetType { .. }
                    )
        )
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_RELATION_CAPABILITIES
    }

    fn not_evaluated_cause(&self, context: &RuleContext<'_>) -> Option<EvidenceCode> {
        let Mutation::AlterTable(alter) = context.mutation() else {
            return None;
        };
        if !matches!(
            alter.action,
            AlterTableActionMutation::DropColumn { .. } | AlterTableActionMutation::SetType { .. }
        ) {
            return None;
        }
        let state = context.state();
        if !state.baseline_is_available() || state.pg_version().conservative_num() < 150_000 {
            return None;
        }
        if (state.capability_bits & CAPABILITY_PUB_REL_COLUMNS) == 0
            && table_is_in_explicit_publication(state, context.pre_state(), &alter.id)
            && self.evaluate(context).is_empty()
        {
            return Some(EvidenceCode::CatalogCoverageIncomplete);
        }
        None
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let state = context.state();
        if state.pg_version().conservative_num() < 150_000 {
            return Vec::new();
        }
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let (name, is_set_type, cascade) = match &alter.action {
            AlterTableActionMutation::DropColumn { name, cascade, .. } => (name, false, *cascade),
            AlterTableActionMutation::SetType { column, .. } => (column, true, false),
            _ => return Vec::new(),
        };
        let pre = context.pre_state();
        let resolved_table = state.local.graph.resolve_rename(&alter.id).clone();
        let mut drop_targets = HashSet::from([resolved_table.clone()]);
        drop_targets.extend(state.local.graph.partition_descendants(&resolved_table));
        drop_targets.extend(state.inherited_descendants(&resolved_table));

        let mut matching_pubs: Vec<String> = pre
            .publication_rel_columns
            .iter()
            .filter(|((pub_name, tid), cols)| {
                if !(drop_targets.contains(state.local.graph.resolve_rename(tid))
                    && cols.contains(name))
                {
                    return false;
                }
                if !is_set_type {
                    return true;
                }
                // PG 15-18 allows SET TYPE on column-list-only columns; only reject when a row filter exists
                // (or when the publication table object is not modeled in detail).
                match pre.publications.get(pub_name) {
                    Some(pub_state) => match &pub_state.scope {
                        PublicationScope::Explicit(objects) => {
                            let mut found_obj = false;
                            let mut has_row_filter = false;
                            for obj in objects {
                                if let PublicationObjectFact::Table {
                                    name: tbl_name,
                                    row_filter,
                                    ..
                                } = obj
                                {
                                    let obj_tid = state.resolve_relation_id(tbl_name);
                                    let resolved_obj = state.local.graph.resolve_rename(&obj_tid);
                                    if resolved_obj == state.local.graph.resolve_rename(tid) {
                                        found_obj = true;
                                        if row_filter.is_some() {
                                            has_row_filter = true;
                                        }
                                    }
                                }
                            }
                            !found_obj || has_row_filter
                        }
                        _ => true,
                    },
                    None => true,
                }
            })
            .map(|((pub_name, _), _)| pub_name.clone())
            .collect();

        for pub_state in pre.publications.values() {
            if let PublicationScope::Explicit(objects) = &pub_state.scope {
                for obj in objects {
                    if let PublicationObjectFact::Table {
                        name: tbl_name,
                        columns,
                        row_filter,
                        ..
                    } = obj
                    {
                        let pub_tid = state.resolve_relation_id(tbl_name);
                        let resolved_pub_tid = state.local.graph.resolve_rename(&pub_tid);
                        if drop_targets.contains(resolved_pub_tid) {
                            let in_cols = !is_set_type
                                && columns
                                    .as_ref()
                                    .is_some_and(|cols| cols.iter().any(|c| c == name));
                            let in_rf = row_filter.as_ref().is_some_and(|rf| {
                                row_filter_columns(rf, &resolved_pub_tid.name).contains(name)
                            });
                            if (in_cols || in_rf) && !matching_pubs.contains(&pub_state.name) {
                                matching_pubs.push(pub_state.name.clone());
                            }
                        }
                    }
                }
            }
        }
        if matching_pubs.is_empty() {
            return Vec::new();
        }
        matching_pubs.sort();
        matching_pubs.dedup();
        let pub_list = matching_pubs.join(", ");
        let reason = if is_set_type {
            format!(
                "Changing type of column '{}.{}' is rejected (SQLSTATE 0A000) because publication(s) {} reference it in a row filter or column list.",
                alter.id, name, pub_list
            )
        } else if cascade {
            format!(
                "Dropping column '{}.{}' with CASCADE silently evicts table '{}' (or its partition) from publication(s): {}.",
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

    fn check_ri_against_pub_object(
        pub_name: &str,
        table_id: &ObjectId,
        rel: &RelationState,
        ri_cols: Option<&BTreeSet<String>>,
        columns: Option<&[String]>,
        row_filter: Option<&PublicationRowFilter>,
        out: &mut Vec<Violation>,
    ) {
        if let Some(pub_cols) = columns {
            let pub_col_set: BTreeSet<&str> = pub_cols.iter().map(String::as_str).collect();
            let required_cols: BTreeSet<String> = match ri_cols {
                Some(cols) => cols.clone(),
                None => rel
                    .columns
                    .iter()
                    .filter(|c| c.generated != Some(true))
                    .map(|c| c.name.clone())
                    .collect(),
            };
            let missing: Vec<String> = required_cols
                .into_iter()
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
                        missing.join(", ")
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_cols_{}_{}", Self::ID, pub_name, table_id)),
                    sql: None,
                });
            }
        }
        if let (Some(rf), Some(ri)) = (row_filter, ri_cols) {
            let rf_cols = row_filter_columns(rf, &table_id.name);
            let uncovered: Vec<&String> = rf_cols.iter().filter(|c| !ri.contains(*c)).collect();
            if !uncovered.is_empty() {
                let sqlstate = if ri.is_empty() { "55000" } else { "42P10" };
                out.push(Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: table_id.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Publication '{}' row filter on '{}' references column(s) ({}) outside its REPLICA IDENTITY (SQLSTATE {}).",
                        pub_name,
                        table_id,
                        uncovered
                            .into_iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", "),
                        sqlstate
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
            only,
            include_partitions,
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
        let mut check_ids = vec![table_id.clone()];
        if rel.partition_type.is_some()
            && (!*only
                || *include_partitions
                || pub_state.is_some_and(publication_publishes_via_partition_root))
        {
            check_ids.extend(state.local.graph.partition_descendants(&table_id));
        }
        for tid in check_ids {
            let Some(trel) = pre_state.relations.get(&tid) else {
                continue;
            };
            let ri_cols = effective_replica_identity_columns(state, pre_state, &tid, trel);
            Self::check_ri_against_pub_object(
                pub_name,
                &tid,
                trel,
                ri_cols.as_ref(),
                columns.as_deref(),
                row_filter.as_ref(),
                out,
            );
        }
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
                    AlterPublicationActionFact::SetOptions(options) => {
                        let enables_ud =
                            options
                                .iter()
                                .find(|o| o.name == "publish")
                                .is_some_and(|o| {
                                    o.value.as_deref().unwrap_or("").split(',').any(|op| {
                                        let op = op.trim();
                                        op.eq_ignore_ascii_case("update")
                                            || op.eq_ignore_ascii_case("delete")
                                    })
                                });
                        if enables_ud
                            && let Some(ps) = pub_state
                            && let PublicationScope::Explicit(objects) = &ps.scope
                        {
                            for obj in objects {
                                Self::check_table_object(state, pre, &p.name, None, obj, &mut out);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Mutation::AlterTable(alter) => {
                let Some(rel) = pre.relations.get(&alter.id) else {
                    return out;
                };
                let new_ri: Option<Option<BTreeSet<String>>> = match &alter.action {
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Full,
                    } => Some(None),
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Nothing,
                    } => Some(Some(BTreeSet::new())),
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
                        Some(Some(cols))
                    }
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Default,
                    } => Some(Some(pk_columns_for_table(state, pre, &alter.id))),
                    AlterTableActionMutation::DropConstraint { name, .. }
                        if constraint_backs_replica_identity(pre, &alter.id, rel, name) =>
                    {
                        Some(Some(BTreeSet::new()))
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
                        Some(Some(cols))
                    }
                    _ => None,
                };
                if let Some(ri_cols) = new_ri {
                    let resolved = state.local.graph.resolve_rename(&alter.id);
                    for pub_state in table_publications(state, pre, &alter.id) {
                        if !publication_publishes_op(pub_state, "update")
                            && !publication_publishes_op(pub_state, "delete")
                        {
                            continue;
                        }
                        let pubviaroot = publication_publishes_via_partition_root(pub_state);
                        if let PublicationScope::Explicit(objects) = &pub_state.scope {
                            for obj in objects {
                                if let PublicationObjectFact::Table {
                                    name,
                                    only,
                                    include_partitions,
                                    columns,
                                    row_filter,
                                    ..
                                } = obj
                                    && table_matches_pub_object(
                                        state,
                                        name,
                                        *only,
                                        *include_partitions,
                                        pubviaroot,
                                        resolved,
                                    )
                                {
                                    Self::check_ri_against_pub_object(
                                        &pub_state.name,
                                        &alter.id,
                                        rel,
                                        ri_cols.as_ref(),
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
        if !is_replicated_table_candidate(rel) {
            return Vec::new();
        }
        if matches!(rel.replica_identity.as_deref(), Some("f") | Some("FULL")) {
            return Vec::new();
        }
        if rel.generation > 0 {
            return Vec::new();
        }
        let state = context.state();
        let pre = context.pre_state();
        let effective_rows: Option<u64> = if rel.partition_type.is_some() {
            let children = state.local.graph.partition_descendants(&alter.id);
            let mut sum = 0u64;
            let mut any_known = false;
            for child in children {
                if let Some(child_rel) = pre.relations.get(&child)
                    && let Some(r) = child_rel.estimated_rows
                {
                    sum = sum.saturating_add(r);
                    any_known = true;
                }
            }
            if any_known {
                Some(sum)
            } else {
                rel.estimated_rows
            }
        } else {
            rel.estimated_rows
        };
        if effective_rows == Some(0) {
            return Vec::new();
        }
        let t1 = context.config().rule_tier1_threshold(Self::ID);
        let t2 = context.config().rule_tier2_threshold(Self::ID);
        let rows_for_tier = effective_rows.unwrap_or(context.config().default_rows);
        let (tier, row_desc) = match effective_rows {
            Some(rows) if rows >= t1 => (ViolationTier::Tier1, format!("~{rows} rows")),
            Some(rows) if rows >= t2 => (ViolationTier::Tier2, format!("~{rows} rows")),
            Some(rows) => (ViolationTier::Tier3, format!("~{rows} rows")),
            None => {
                let t = if rows_for_tier >= t1 {
                    ViolationTier::Tier1
                } else if rows_for_tier >= t2 {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };
                (
                    t,
                    format!("unknown row count; assumed ~{rows_for_tier} rows"),
                )
            }
        };
        vec![Violation {
            source_range: None,
            rule_id: Self::ID,
            object_kind: ObjectKind::Table,
            object_name: alter.id.to_string(),
            tier,
            reason: format!(
                "Setting REPLICA IDENTITY FULL on table '{}' ({}) logs entire before-images to WAL (amplifying WAL volume, especially with wide/TOASTed columns) and can force sequential scans on logical replication subscribers.",
                alter.id, row_desc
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
        if context.result().is_conflict() && !context.result().is_concurrent_transaction_conflict()
        {
            return Vec::new();
        }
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
                        object_kind: ObjectKind::Subscription,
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
                    AlterSubscriptionActionFact::SetOptions(opts) => {
                        opts.iter().any(|o| o.name.eq_ignore_ascii_case("failover"))
                            || sub_bool_opt(Some(opts), "two_phase") == Some(false)
                    }
                    _ => false,
                };
                if forbidden {
                    vec![Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Subscription,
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
                let has_slot = match context.pre_state().subscriptions.get(&s.name) {
                    Some(sub) => sub.slot_name.is_some(),
                    // Without a baseline cache or Subscriptions coverage, PostgreSQL creates a slot
                    // by default for subscriptions unless explicitly detached with `slot_name = NONE`.
                    None => {
                        !state.baseline_is_available()
                            || !state.baseline_has_coverage(
                                crate::_internal::db::cache::CatalogFamily::Subscriptions,
                            )
                    }
                };
                if has_slot {
                    vec![Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Subscription,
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
        if !state.baseline_is_available() || context.result().is_noop() {
            return None;
        }
        let pre = context.pre_state();
        let any_present = p.names.iter().any(|n| pre.publications.contains_key(n));
        if !any_present {
            return None;
        }
        let any_unmatched_baseline_pub = p.names.iter().any(|n| {
            pre.publications.get(n).is_some_and(|ps| ps.generation == 0)
                && !pre
                    .subscriptions
                    .values()
                    .any(|sub| sub.publications.contains(n))
        });
        if any_unmatched_baseline_pub
            && ((state.capability_bits & CAPABILITY_LOGICAL_SLOTS) == 0
                || !state.baseline_has_coverage(
                    crate::_internal::db::cache::CatalogFamily::Subscriptions,
                ))
        {
            return Some(EvidenceCode::CatalogCoverageIncomplete);
        }
        None
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::DropPublication(p) = context.mutation() else {
            return Vec::new();
        };
        let state = context.state();
        let pre = context.pre_state();
        let mut out = Vec::new();
        let active_pgoutput_slots: Vec<&str> = state
            .logical_replication_slots
            .iter()
            .filter(|s| s.plugin == "pgoutput" && !s.temporary)
            .map(|s| s.slot_name.as_str())
            .collect();
        for pub_name in &p.names {
            let Some(pub_state) = pre.publications.get(pub_name) else {
                continue;
            };
            let local_subs: Vec<&str> = pre
                .subscriptions
                .values()
                .filter(|sub| sub.publications.contains(pub_name))
                .map(|sub| sub.name.as_str())
                .collect();
            let syncing_rel_count: usize = local_subs
                .iter()
                .filter_map(|sub_name| state.subscription_relations.get(*sub_name))
                .flat_map(|rels| rels.iter())
                .filter(|rel| rel.state != "r")
                .count();
            let has_external_slots = pub_state.generation == 0 && !active_pgoutput_slots.is_empty();
            if !local_subs.is_empty() || has_external_slots {
                let mut detail_parts = Vec::new();
                if !local_subs.is_empty() {
                    if syncing_rel_count > 0 {
                        detail_parts.push(format!(
                            "local subscription(s): {} ({} relation(s) still syncing)",
                            local_subs.join(", "),
                            syncing_rel_count
                        ));
                    } else {
                        detail_parts
                            .push(format!("local subscription(s): {}", local_subs.join(", ")));
                    }
                }
                if has_external_slots {
                    detail_parts.push(format!(
                        "active pgoutput logical slot(s): {}",
                        active_pgoutput_slots.join(", ")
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
        let Some(rel) = pre.relations.get(table_id) else {
            return false;
        };
        if !is_replicated_table_candidate(rel) {
            return false;
        }
        !rel.identity_columns.is_empty()
            || pre.sequences.values().any(|seq| {
                seq.owned_by
                    .as_ref()
                    .is_some_and(|(tid, _)| tid == table_id)
            })
    }

    fn collect_scope_tables(
        state: &AnalysisState,
        pre: &PreState,
        scope: &PublicationScope,
    ) -> Vec<ObjectId> {
        let current_schema = state.creation_schema().unwrap_or("public");
        let mut tables = Vec::new();
        match scope {
            PublicationScope::AllTables { except } => {
                for (tid, rel) in &pre.relations {
                    if is_replicated_table_candidate(rel)
                        && !except
                            .iter()
                            .any(|e| e == &tid.name || e == &tid.to_string())
                    {
                        tables.push(tid.clone());
                    }
                }
            }
            PublicationScope::Explicit(objects) => {
                for obj in objects {
                    match obj {
                        PublicationObjectFact::Table { name, only, .. } => {
                            let tid = state.resolve_relation_id(name);
                            tables.push(tid.clone());
                            if !*only {
                                tables.extend(state.local.graph.partition_descendants(&tid));
                            }
                        }
                        PublicationObjectFact::SchemaTables { schema, .. } => {
                            for (tid, rel) in &pre.relations {
                                if is_replicated_table_candidate(rel) && &tid.schema == schema {
                                    tables.push(tid.clone());
                                }
                            }
                        }
                        PublicationObjectFact::CurrentSchemaShorthand => {
                            for (tid, rel) in &pre.relations {
                                if is_replicated_table_candidate(rel)
                                    && tid.schema == current_schema
                                {
                                    tables.push(tid.clone());
                                }
                            }
                        }
                        PublicationObjectFact::Unknown => {}
                    }
                }
            }
        }
        tables.sort_by(|a, b| a.cmp_identity(b));
        tables.dedup();
        tables
    }

    fn emit_for_tables(pub_name: &str, pre: &PreState, tables: Vec<ObjectId>) -> Vec<Violation> {
        let mut out = Vec::new();
        for table_id in tables {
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
                    dedup_key: Some(format!("{}_{}_{}", Self::ID, pub_name, table_id)),
                    sql: None,
                });
            }
        }
        out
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
        if context.result().is_conflict() {
            return Vec::new();
        }
        let state = context.state();
        if state.pg_version().conservative_num() >= 190_000 {
            return Vec::new();
        }
        let pre = context.pre_state();
        match context.mutation() {
            Mutation::CreateTable(ct) => {
                if ct.persistence
                    != crate::_internal::analysis::mutations::PersistenceMutation::Permanent
                {
                    return Vec::new();
                }
                let seq_cols: Vec<&str> = ct
                    .columns
                    .iter()
                    .filter(|c| {
                        c.identity_sequence.is_some()
                            || matches!(
                                c.ty.as_deref()
                                    .unwrap_or("")
                                    .trim()
                                    .to_ascii_lowercase()
                                    .as_str(),
                                "serial"
                                    | "serial4"
                                    | "bigserial"
                                    | "serial8"
                                    | "smallserial"
                                    | "serial2"
                            )
                    })
                    .map(|c| c.name.as_str())
                    .collect();
                if seq_cols.is_empty() {
                    return Vec::new();
                }
                let check_tid = ct.partition_of.as_ref().unwrap_or(&ct.id);
                if table_publications(state, pre, check_tid).is_empty() {
                    return Vec::new();
                }
                seq_cols
                    .into_iter()
                    .map(|col_name| Violation {
                        source_range: None,
                        rule_id: Self::ID,
                        object_kind: ObjectKind::Table,
                        object_name: format!("{}.{}", ct.id, col_name),
                        tier: ViolationTier::Tier2,
                        reason: format!(
                            "Sequence backing '{}.{}' on published table '{}' is not synchronized by PostgreSQL logical replication.",
                            ct.id, col_name, ct.id
                        ),
                        recipe: Self::RECIPE,
                        dedup_key: Some(format!("{}_{}_{}", Self::ID, ct.id, col_name)),
                        sql: None,
                    })
                    .collect()
            }
            Mutation::CreateSequence(cs) => {
                let Some((ref tid, ref col_name)) = cs.owned_by else {
                    return Vec::new();
                };
                if table_publications(state, pre, tid).is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Sequence,
                    object_name: cs.id.to_string(),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Sequence '{}' owned by published table '{}.{}' is not synchronized by PostgreSQL logical replication.",
                        cs.id, tid, col_name
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, cs.id)),
                    sql: None,
                }]
            }
            Mutation::AlterSequence(alter) => {
                let owned = alter.options.iter().rev().find_map(|opt| match opt {
                    crate::_internal::analysis::mutations::SequenceOptionMutation::OwnedBy(o) => {
                        o.as_ref()
                    }
                    _ => None,
                });
                let Some((tid, col_name)) = owned else {
                    return Vec::new();
                };
                if table_publications(state, pre, tid).is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Sequence,
                    object_name: alter.id.to_string(),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Sequence '{}' owned by published table '{}.{}' is not synchronized by PostgreSQL logical replication.",
                        alter.id, tid, col_name
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}", Self::ID, alter.id)),
                    sql: None,
                }]
            }
            Mutation::AlterTable(alter) => {
                let Some(rel) = pre.relations.get(&alter.id) else {
                    return Vec::new();
                };
                if !is_replicated_table_candidate(rel) {
                    return Vec::new();
                }
                let col_name = match &alter.action {
                    AlterTableActionMutation::AddColumn {
                        name,
                        ty,
                        identity_sequence,
                        ..
                    } => {
                        let is_serial = ty.as_deref().is_some_and(|t| {
                            matches!(
                                t.trim().to_ascii_lowercase().as_str(),
                                "serial"
                                    | "serial4"
                                    | "bigserial"
                                    | "serial8"
                                    | "smallserial"
                                    | "serial2"
                            )
                        });
                        if !is_serial && identity_sequence.is_none() {
                            return Vec::new();
                        }
                        name.as_str()
                    }
                    AlterTableActionMutation::AddIdentity { column, .. } => column.as_str(),
                    _ => return Vec::new(),
                };
                if table_publications(state, pre, &alter.id).is_empty() {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: format!("{}.{}", alter.id, col_name),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Sequence backing '{}.{}' on published table '{}' is not synchronized by PostgreSQL logical replication.",
                        alter.id, col_name, alter.id
                    ),
                    recipe: Self::RECIPE,
                    dedup_key: Some(format!("{}_{}_{}", Self::ID, alter.id, col_name)),
                    sql: None,
                }]
            }
            Mutation::CreatePublication(p) => {
                let tables = Self::collect_scope_tables(state, pre, &p.scope);
                Self::emit_for_tables(&p.name, pre, tables)
            }
            Mutation::AlterPublication(p) => {
                let tables = match &p.action {
                    AlterPublicationActionFact::AddObjects(objs) => Self::collect_scope_tables(
                        state,
                        pre,
                        &PublicationScope::Explicit(objs.clone()),
                    ),
                    AlterPublicationActionFact::SetObjects(scope) => {
                        Self::collect_scope_tables(state, pre, scope)
                    }
                    _ => return Vec::new(),
                };
                Self::emit_for_tables(&p.name, pre, tables)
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
            0,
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
                generation: 0,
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

    #[test]
    fn e2e_partitioned_parent_dml_missing_leaf_replica_identity() {
        let mut cache = base_v12_4_cache();
        let mut parent = make_table(
            "public",
            "logs_p",
            &[("id", "bigint"), ("msg", "text")],
            100,
        );
        parent.partition_type = Some("range".to_string());
        let child = make_table(
            "public",
            "logs_p_1",
            &[("id", "bigint"), ("msg", "text")],
            100,
        );
        cache.relations.insert(parent.id.clone(), parent);
        cache.relations.insert(child.id.clone(), child);
        cache.inheritances.push(InheritanceCache {
            parent: ObjectId::new("public", "logs_p"),
            child: ObjectId::new("public", "logs_p_1"),
            sequence: 1,
            is_partition: true,
            detach_pending: false,
        });
        cache.publications.insert(
            "pub_logs".to_string(),
            PublicationState {
                name: "pub_logs".to_string(),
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
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "UPDATE public.logs_p SET msg = 'a' WHERE id = 1;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations.iter().any(|v| {
                v.rule_id == "publication-missing-replica-identity"
                    && v.object_name == "public.logs_p_1"
            }),
            "expected leaf partition RI violation on parent UPDATE: {violations:?}"
        );
    }

    #[test]
    fn e2e_ban_downgrade_unique_constraint_backing_replica_identity() {
        let mut cache = base_v12_4_cache();
        let mut t = make_table(
            "public",
            "accounts",
            &[("id", "bigint"), ("code", "text")],
            100,
        );
        t.replica_identity = Some("USING INDEX accounts_code_key".to_string());
        cache.relations.insert(t.id.clone(), t);
        cache.constraints.push(ConstraintState {
            table_id: ObjectId::new("public", "accounts"),
            name: "accounts_code_key".to_string(),
            kind: ConstraintKind::Unique,
            validated: true,
            definition: None,
            backing_index: Some(ObjectId::new("public", "accounts_code_key")),
        });
        cache.indexes.push(make_index(
            "public",
            "accounts_code_key",
            "accounts",
            &["code"],
        ));
        cache.publications.insert(
            "pub_acc".to_string(),
            PublicationState {
                name: "pub_acc".to_string(),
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
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "ALTER TABLE public.accounts DROP CONSTRAINT accounts_code_key;",
                &mut state,
            )
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "ban-replica-identity-downgrade"),
            "dropping UNIQUE constraint backing REPLICA IDENTITY USING INDEX must flag: {violations:?}"
        );
    }

    #[test]
    fn e2e_replicated_nullable_add_column_and_unlogged_skip() {
        let mut cache = base_v12_4_cache();
        let perm = make_table("public", "users", &[("id", "bigint")], 100);
        let mut unlogged = make_table("public", "scratch", &[("id", "bigint")], 100);
        unlogged.persistence = Persistence::Unlogged;
        cache.relations.insert(perm.id.clone(), perm);
        cache.relations.insert(unlogged.id.clone(), unlogged);
        cache.publications.insert(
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
        let engine = SafeMigrateEngine::new(Config::default());

        let mut s_perm = AnalysisState::new(cache.clone());
        let v_perm = engine
            .analyze("ALTER TABLE public.users ADD COLUMN bio text;", &mut s_perm)
            .unwrap();
        assert!(
            v_perm.iter().any(|v| {
                v.rule_id == "replicated-table-breaking-ddl" && v.tier == ViolationTier::Tier1
            }),
            "nullable ADD COLUMN on published table must flag Tier1: {v_perm:?}"
        );

        let mut s_unlogged = AnalysisState::new(cache);
        let v_unlogged = engine
            .analyze(
                "ALTER TABLE public.scratch ADD COLUMN tmp text; ALTER TABLE public.scratch RENAME TO scratch2;",
                &mut s_unlogged,
            )
            .unwrap();
        assert!(
            !v_unlogged
                .iter()
                .any(|v| v.rule_id == "replicated-table-breaking-ddl"),
            "UNLOGGED table must not trigger replicated-table-breaking-ddl: {v_unlogged:?}"
        );
    }

    #[test]
    fn e2e_row_filter_eviction_uses_pre_state_pg14_gate_and_partition_cascade() {
        let mut cache = base_v12_4_cache();
        let mut parent = make_table(
            "public",
            "orders_p",
            &[("id", "bigint"), ("status", "text")],
            100,
        );
        parent.partition_type = Some("range".to_string());
        let child = make_table(
            "public",
            "orders_p_1",
            &[("id", "bigint"), ("status", "text")],
            100,
        );
        cache.relations.insert(parent.id.clone(), parent);
        cache.relations.insert(child.id.clone(), child);
        cache.inheritances.push(InheritanceCache {
            parent: ObjectId::new("public", "orders_p"),
            child: ObjectId::new("public", "orders_p_1"),
            sequence: 1,
            is_partition: true,
            detach_pending: false,
        });
        // Deliberately leave row_filter = None on PublicationState so ONLY publication_rel_columns
        // (captured in PreState before commit.rs evicts it) can trigger the rule!
        cache.publications.insert(
            "pub_leaf".to_string(),
            PublicationState {
                name: "pub_leaf".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "orders_p_1"),
                    only: true,
                    include_partitions: false,
                    columns: None,
                    row_filter: None,
                }]),
                params: vec![],
                generation: 1,
            },
        );
        cache.publication_rel_columns.insert(
            (
                "pub_leaf".to_string(),
                ObjectId::new("public", "orders_p_1"),
            ),
            ["status".to_string()].into_iter().collect(),
        );

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s_pg17 = AnalysisState::new(cache.clone());
        let v_pg17 = engine
            .analyze(
                "ALTER TABLE public.orders_p DROP COLUMN status CASCADE;",
                &mut s_pg17,
            )
            .unwrap();
        assert!(
            v_pg17.iter().any(|v| {
                v.rule_id == "publication-row-filter-eviction" && v.reason.contains("CASCADE")
            }),
            "PreState publication_rel_columns must catch parent CASCADE evicting leaf partition: {v_pg17:?}"
        );
        assert!(
            !s_pg17.local.publication_rel_columns.contains_key(&(
                "pub_leaf".to_string(),
                ObjectId::new("public", "orders_p_1")
            )),
            "commit.rs must evict leaf partition from post-state publication_rel_columns"
        );

        // PG 14 must gate off publication-row-filter-eviction
        let mut pg14_cache = cache;
        pg14_cache.pg_version_num = Some(140_000);
        let mut s_pg14 = AnalysisState::new(pg14_cache);
        let v_pg14 = engine
            .analyze(
                "ALTER TABLE public.orders_p DROP COLUMN status CASCADE;",
                &mut s_pg14,
            )
            .unwrap();
        assert!(
            !v_pg14
                .iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"),
            "PG 14 must not emit publication-row-filter-eviction: {v_pg14:?}"
        );
    }

    #[test]
    fn e2e_replica_identity_mismatch_on_alter_pub_set_options_and_drop_pk() {
        let mut cache = base_v12_4_cache();
        let mut t = make_table(
            "public",
            "docs",
            &[("id", "bigint"), ("tenant", "text")],
            100,
        );
        t.replica_identity = Some("DEFAULT".to_string());
        cache.relations.insert(t.id.clone(), t);
        cache.constraints.push(ConstraintState {
            table_id: ObjectId::new("public", "docs"),
            name: "docs_pkey".to_string(),
            kind: ConstraintKind::PrimaryKey,
            validated: true,
            definition: None,
            backing_index: Some(ObjectId::new("public", "docs_pkey")),
        });
        cache
            .indexes
            .push(make_index("public", "docs_pkey", "docs", &["id"]));
        cache.publications.insert(
            "pub_ins".to_string(),
            PublicationState {
                name: "pub_ins".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "docs"),
                    only: true,
                    include_partitions: false,
                    columns: None,
                    row_filter: Some(PublicationRowFilter::CatalogSql(
                        "tenant = 'acme'".to_string(),
                    )),
                }]),
                params: vec![AttributeFact {
                    name: "publish".to_string(),
                    namespace: None,
                    value: Some("insert".to_string()),
                }],
                generation: 1,
            },
        );
        let engine = SafeMigrateEngine::new(Config::default());
        let mut s1 = AnalysisState::new(cache);
        let v1 = engine
            .analyze(
                "ALTER PUBLICATION pub_ins SET (publish = 'insert, update');",
                &mut s1,
            )
            .unwrap();
        assert!(
            v1.iter()
                .any(|v| v.rule_id == "replica-identity-column-mismatch"),
            "enabling update on pub with non-RI row filter must flag mismatch: {v1:?}"
        );
    }

    #[test]
    fn e2e_unbounded_ri_full_noop_and_unknown_rows() {
        let mut cache = base_v12_4_cache();
        let mut already_full = make_table("public", "t_full", &[("id", "bigint")], 500_000);
        already_full.replica_identity = Some("FULL".to_string());
        let mut unknown_rows = make_table("public", "t_unk", &[("id", "bigint")], 0);
        unknown_rows.estimated_rows = None;
        cache
            .relations
            .insert(already_full.id.clone(), already_full);
        cache
            .relations
            .insert(unknown_rows.id.clone(), unknown_rows);

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s1 = AnalysisState::new(cache.clone());
        let v1 = engine
            .analyze("ALTER TABLE public.t_full REPLICA IDENTITY FULL;", &mut s1)
            .unwrap();
        assert!(
            !v1.iter()
                .any(|v| v.rule_id == "unbounded-replica-identity-full"),
            "no-op REPLICA IDENTITY FULL must not fire: {v1:?}"
        );

        let mut s2 = AnalysisState::new(cache);
        let v2 = engine
            .analyze("ALTER TABLE public.t_unk REPLICA IDENTITY FULL;", &mut s2)
            .unwrap();
        assert!(
            v2.iter().any(|v| {
                v.rule_id == "unbounded-replica-identity-full"
                    && v.tier == ViolationTier::Tier2
                    && v.reason.contains("unknown row count")
            }),
            "unknown row count should emit Tier2 with honest wording: {v2:?}"
        );
    }

    #[test]
    fn e2e_drop_publication_if_exists_noop_and_subscription_object_kind() {
        let mut cache = base_v12_4_cache();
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
            .analyze("DROP PUBLICATION IF EXISTS does_not_exist;", &mut s1)
            .unwrap();
        assert!(
            !v1.iter()
                .any(|v| v.rule_id == "subscription-uncoordinated-teardown"),
            "no-op DROP PUBLICATION IF EXISTS must not false-positive: {v1:?}"
        );

        let mut s2 = AnalysisState::new(cache);
        let v2 = engine
            .analyze(
                "BEGIN; CREATE SUBSCRIPTION s1 CONNECTION 'host=a' PUBLICATION p; ROLLBACK;",
                &mut s2,
            )
            .unwrap();
        assert!(
            v2.iter().any(|v| {
                v.rule_id == "concurrent-subscription-in-transaction"
                    && v.object_kind
                        == crate::_internal::report::violations::ObjectKind::Subscription
            }),
            "expected ObjectKind::Subscription: {v2:?}"
        );
    }

    #[test]
    fn e2e_unreplicated_sequence_all_tables_and_add_identity_and_unlogged_skip() {
        let mut cache = base_v12_4_cache();
        let mut perm = make_table("public", "orders", &[("id", "bigint")], 100);
        perm.identity_columns.insert(
            "id".to_string(),
            crate::_internal::model::relation::IdentityGeneration::Always,
        );
        let mut unlogged = make_table("public", "temp_orders", &[("id", "bigint")], 100);
        unlogged.persistence = Persistence::Unlogged;
        unlogged.identity_columns.insert(
            "id".to_string(),
            crate::_internal::model::relation::IdentityGeneration::Always,
        );
        let mut plain = make_table("public", "ledger", &[("id", "bigint")], 100);
        plain.columns[0].is_nullable = false;
        cache.relations.insert(perm.id.clone(), perm);
        cache.relations.insert(unlogged.id.clone(), unlogged);
        cache.relations.insert(plain.id.clone(), plain);

        let engine = SafeMigrateEngine::new(Config::default());
        let mut s1 = AnalysisState::new(cache.clone());
        let v1 = engine
            .analyze("CREATE PUBLICATION pub_all FOR ALL TABLES;", &mut s1)
            .unwrap();
        assert!(
            v1.iter().any(|v| {
                v.rule_id == "unreplicated-sequence-warning" && v.object_name == "public.orders"
            }),
            "FOR ALL TABLES must warn on permanent table with identity column: {v1:?}"
        );
        assert!(
            !v1.iter().any(|v| {
                v.rule_id == "unreplicated-sequence-warning"
                    && v.object_name == "public.temp_orders"
            }),
            "FOR ALL TABLES must skip UNLOGGED table: {v1:?}"
        );

        let v2 = engine
            .analyze(
                "ALTER TABLE public.ledger ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY;",
                &mut s1,
            )
            .unwrap();
        assert!(
            v2.iter()
                .any(|v| v.rule_id == "unreplicated-sequence-warning"),
            "ADD GENERATED ALWAYS AS IDENTITY on published table must warn: {v2:?}"
        );
    }

    #[test]
    fn set_type_on_column_list_only_column_is_allowed_while_row_filter_column_halts() {
        let engine = SafeMigrateEngine::new(Config::default());
        let mut cache = base_v12_4_cache();
        cache.insert_baseline(
            ObjectId::new("public", "orders"),
            make_table(
                "public",
                "orders",
                &[("id", "bigint"), ("status", "text"), ("region", "text")],
                1000,
            ),
        );
        cache.publications.insert(
            "pub_orders".to_string(),
            PublicationState {
                name: "pub_orders".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "orders"),
                    only: true,
                    include_partitions: false,
                    columns: Some(vec!["id".to_string(), "status".to_string()]),
                    row_filter: Some(PublicationRowFilter::CatalogSql(
                        "region = 'us'".to_string(),
                    )),
                }]),
                params: vec![],
                generation: 0,
            },
        );
        let mut rel_cols = std::collections::BTreeSet::new();
        rel_cols.insert("id".to_string());
        rel_cols.insert("status".to_string());
        rel_cols.insert("region".to_string());
        cache.publication_rel_columns.insert(
            ("pub_orders".to_string(), ObjectId::new("public", "orders")),
            rel_cols,
        );

        let mut state_rf = AnalysisState::new(cache);
        let v_rf = engine
            .analyze(
                "ALTER TABLE orders ALTER COLUMN region TYPE varchar(16);",
                &mut state_rf,
            )
            .unwrap();
        assert!(
            v_rf.iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"
                    && v.tier == ViolationTier::Tier1),
            "SET TYPE on row-filter column must fire Tier1: {v_rf:#?}"
        );

        // On a publication with ONLY a column list (no row_filter), SET TYPE must NOT fire publication-row-filter-eviction.
        let mut cache_col_only = base_v12_4_cache();
        cache_col_only.insert_baseline(
            ObjectId::new("public", "orders"),
            make_table(
                "public",
                "orders",
                &[("id", "bigint"), ("status", "text")],
                1000,
            ),
        );
        cache_col_only.publications.insert(
            "pub_cols".to_string(),
            PublicationState {
                name: "pub_cols".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "orders"),
                    only: true,
                    include_partitions: false,
                    columns: Some(vec!["id".to_string(), "status".to_string()]),
                    row_filter: None,
                }]),
                params: vec![],
                generation: 0,
            },
        );
        let mut only_cols = std::collections::BTreeSet::new();
        only_cols.insert("id".to_string());
        only_cols.insert("status".to_string());
        cache_col_only.publication_rel_columns.insert(
            ("pub_cols".to_string(), ObjectId::new("public", "orders")),
            only_cols,
        );
        let mut state_col = AnalysisState::new(cache_col_only);
        let v_col = engine
            .analyze(
                "ALTER TABLE orders ALTER COLUMN status TYPE varchar(64);",
                &mut state_col,
            )
            .unwrap();
        assert!(
            !v_col
                .iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"),
            "SET TYPE on column-list-only column must not fire publication-row-filter-eviction: {v_col:#?}"
        );
    }

    #[test]
    fn alter_publication_set_table_clears_stale_row_filter_column_dependencies() {
        let engine = SafeMigrateEngine::new(Config::default());
        let mut cache = base_v12_4_cache();
        cache.insert_baseline(
            ObjectId::new("public", "orders"),
            make_table(
                "public",
                "orders",
                &[("id", "bigint"), ("status", "text")],
                1000,
            ),
        );
        cache.publications.insert(
            "pub_orders".to_string(),
            PublicationState {
                name: "pub_orders".to_string(),
                owner: None,
                scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                    name: qname(Some("public"), "orders"),
                    only: true,
                    include_partitions: false,
                    columns: None,
                    row_filter: Some(PublicationRowFilter::CatalogSql(
                        "status <> 'x'".to_string(),
                    )),
                }]),
                params: vec![],
                generation: 0,
            },
        );
        let mut rel_cols = std::collections::BTreeSet::new();
        rel_cols.insert("status".to_string());
        cache.publication_rel_columns.insert(
            ("pub_orders".to_string(), ObjectId::new("public", "orders")),
            rel_cols,
        );

        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze(
                "ALTER PUBLICATION pub_orders SET TABLE orders;
                 ALTER TABLE orders DROP COLUMN status;",
                &mut state,
            )
            .unwrap();
        assert!(
            !violations
                .iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"),
            "SET TABLE without row filter must clear stale publication_rel_columns: {violations:#?}"
        );
    }

    #[test]
    fn drop_publication_warns_for_inactive_persistent_pgoutput_slot() {
        let engine = SafeMigrateEngine::new(Config::default());
        let mut cache = base_v12_4_cache();
        cache.publications.insert(
            "pub_events".to_string(),
            PublicationState {
                name: "pub_events".to_string(),
                owner: None,
                scope: PublicationScope::AllTables { except: vec![] },
                params: vec![],
                generation: 0,
            },
        );
        cache
            .logical_replication_slots
            .push(LogicalReplicationSlotCache {
                slot_name: "sub_analytics_slot".to_string(),
                plugin: "pgoutput".to_string(),
                slot_type: "logical".to_string(),
                database: Some("app".to_string()),
                temporary: false,
                active: false,
                restart_lsn: None,
                confirmed_flush_lsn: None,
            });
        let mut state = AnalysisState::new(cache);
        let violations = engine
            .analyze("DROP PUBLICATION pub_events;", &mut state)
            .unwrap();
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == "subscription-uncoordinated-teardown"),
            "inactive persistent pgoutput slot must trigger subscription-uncoordinated-teardown: {violations:#?}"
        );
    }
}
