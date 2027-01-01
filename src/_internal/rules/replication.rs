//! Logical replication and CDC safety rules:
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
    let Some(param) = publication.params.iter().find(|p| p.name == "publish") else {
        return true;
    };
    param
        .value
        .as_deref()
        .unwrap_or("")
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(op))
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

pub(crate) fn except_entry_matches_table(
    state: &AnalysisState,
    entry: &str,
    tid: &ObjectId,
) -> bool {
    let (schema_part, (tbl, _)) =
        crate::_internal::analysis::expr_ir::ExprIr::split_qualified_ident(entry);
    match schema_part {
        Some((sch, _)) => tid.schema == sch && tid.name == tbl,
        None => {
            let qname = crate::_internal::ast::identifiers::QualifiedName::new(
                None,
                crate::_internal::ast::identifiers::Ident::new(tbl, true),
            );
            let resolved_entry = state.resolve_relation_id(&qname);
            state.local.graph.resolve_rename(&resolved_entry) == tid
        }
    }
}

fn except_matches_table(
    state: &AnalysisState,
    except: &[String],
    resolved: &ObjectId,
    ancestors: &[ObjectId],
) -> bool {
    except.iter().any(|entry| {
        except_entry_matches_table(state, entry, resolved)
            || ancestors
                .iter()
                .any(|anc| except_entry_matches_table(state, entry, anc))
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
            !except_matches_table(state, except, resolved, &ancestors)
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
    state.local.subscriptions.iter().any(|(sub_name, overlay)| {
        if !matches!(
            overlay,
            crate::_internal::model::replication::SubscriptionOverlay::Present(_)
        ) {
            return false;
        }
        let Some(baseline_name) = state.local.subscription_baseline_names.get(sub_name) else {
            return false;
        };
        state
            .subscription_relations
            .get(baseline_name)
            .is_some_and(|rels| {
                rels.iter()
                    .any(|r| state.local.graph.resolve_rename(&r.relation) == resolved)
            })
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
        // Bare `"i"`/`"INDEX"` means an index-backed replica identity whose backing index name
        // is not recorded; treat its columns as unknown rather than NOTHING.
        // Bare `"USING INDEX"` (no index name) is written by `clear_index_settings` when the
        // backing replica-identity index is dropped, leaving no usable identity (SQLSTATE 55000).
        Some("f") | Some("FULL") | Some("i") | Some("INDEX") => None,
        Some("n") | Some("NOTHING") | Some("USING INDEX") => Some(BTreeSet::new()),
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

pub(crate) fn row_filter_columns(rf: &PublicationRowFilter, table_name: &str) -> BTreeSet<String> {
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

fn row_filter_might_reference_column(
    rf: &PublicationRowFilter,
    table_name: &str,
    column_name: &str,
) -> bool {
    match rf {
        PublicationRowFilter::Parsed(_) => row_filter_columns(rf, table_name).contains(column_name),
        PublicationRowFilter::CatalogSql(sql) => {
            match ExprVisitor::parse_expression_preserving_partials(sql) {
                Some(ir) => {
                    let mut cols = BTreeSet::new();
                    collect_expr_ir_columns(&ir, table_name, &mut cols);
                    cols.contains(column_name)
                }
                // Conservative fallback: an unparseable catalog row filter may reference the column.
                None => true,
            }
        }
    }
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreatePublication(_) | Mutation::AlterPublication(_) => true,
            Mutation::CreateTable(ct) => ct.persistence
                == crate::_internal::analysis::mutations::PersistenceMutation::Permanent
                && ct.partition_by.is_none()
                && !ct.table_constraints.iter().any(|c| {
                    matches!(
                        c,
                        crate::_internal::analysis::facts::TableConstraintFact::PrimaryKey { .. }
                    )
                })
                && !ct.columns.iter().any(|c| c.is_primary_key),
            Mutation::Dml(dml) => {
                dml.kind == DmlKind::Update
                    || dml.kind == DmlKind::Delete
                    || dml.on_conflict.as_ref().is_some_and(|oc| {
                        matches!(oc.action, DmlConflictActionFact::DoUpdate { .. })
                    })
                    || dml.merge_actions.iter().any(|a| {
                        matches!(
                            a,
                            DmlMergeActionFact::Update { .. } | DmlMergeActionFact::Delete
                        )
                    })
            }
            Mutation::AlterTable(alter) => matches!(
                alter.action,
                AlterTableActionMutation::AttachPartition { .. }
                    | AlterTableActionMutation::SetPersistence { .. }
            ),
            _ => false,
        }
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
                let only_all_tables = pubs
                    .iter()
                    .all(|p| matches!(p.scope, PublicationScope::AllTables { .. }));
                let tier = if only_all_tables {
                    ViolationTier::Tier3
                } else {
                    ViolationTier::Tier1
                };
                return vec![Violation {
                    source_range: None,
                    rule_id: Self::ID,
                    object_kind: ObjectKind::Table,
                    object_name: ct.id.to_string(),
                    tier,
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::DropIndex(_))
            || matches!(
                mutation,
                Mutation::AlterTable(alter)
                    if matches!(
                        alter.action,
                        AlterTableActionMutation::SetReplicaIdentity { .. }
                            | AlterTableActionMutation::DropConstraint { .. }
                            | AlterTableActionMutation::DropColumn { .. }
                    )
            )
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
                    // Parse a PG UNIQUE (...) column list respecting quoted identifiers
                    // (including embedded commas, uppercase, and escaped "" quotes).
                    let extract_unique_cols = |def: &str| -> Option<Vec<String>> {
                        let start = def.find('(')?;
                        let rest = &def[start + 1..];
                        let mut cols = Vec::new();
                        let mut chars = rest.chars().peekable();
                        let mut current = String::new();
                        let mut in_quotes = false;
                        let mut was_quoted = false;
                        let mut closed = false;
                        while let Some(ch) = chars.next() {
                            if in_quotes {
                                if ch == '"' {
                                    if chars.peek() == Some(&'"') {
                                        chars.next();
                                        current.push('"');
                                    } else {
                                        in_quotes = false;
                                    }
                                } else {
                                    current.push(ch);
                                }
                            } else {
                                match ch {
                                    '"' => {
                                        in_quotes = true;
                                        was_quoted = true;
                                    }
                                    ',' => {
                                        if was_quoted {
                                            if !current.is_empty() {
                                                cols.push(std::mem::take(&mut current));
                                            }
                                        } else {
                                            let trimmed = current.trim();
                                            if !trimmed.is_empty() {
                                                cols.push(trimmed.to_ascii_lowercase());
                                            }
                                            current.clear();
                                        }
                                        was_quoted = false;
                                    }
                                    ')' => {
                                        if was_quoted {
                                            if !current.is_empty() {
                                                cols.push(std::mem::take(&mut current));
                                            }
                                        } else {
                                            let trimmed = current.trim();
                                            if !trimmed.is_empty() {
                                                cols.push(trimmed.to_ascii_lowercase());
                                            }
                                            current.clear();
                                        }
                                        closed = true;
                                        break;
                                    }
                                    c if c.is_whitespace() && was_quoted => {}
                                    _ => current.push(ch),
                                }
                            }
                        }
                        (closed && !cols.is_empty()).then_some(cols)
                    };
                    let parent_cols: Option<Vec<String>> = parent_constraint
                        .and_then(|pc| pc.definition.as_deref())
                        .and_then(extract_unique_cols)
                        .or_else(|| {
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
                            })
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
                                            && c.backing_index.as_ref().is_some_and(|bi| {
                                                bi.schema == tid.schema && bi.name == idx_name
                                            })
                                            && parent_cols.as_ref().is_some_and(|pcols| {
                                                c.definition
                                                    .as_deref()
                                                    .and_then(extract_unique_cols)
                                                    .as_ref()
                                                    == Some(pcols)
                                                    || state.local.graph.edges().iter().any(|e| {
                                                        state.local.graph.resolve_rename(&e.dependent)
                                                            == &tid
                                                            && matches!(
                                                                &e.kind,
                                                                DependencyKind::ConstraintOnRelation {
                                                                    constraint_name,
                                                                    columns,
                                                                    ..
                                                                } if constraint_name == cname
                                                                    && columns == pcols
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
                    for edge in &pre.indexes {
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
        let ancestors = partition_ancestors(state, resolved);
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
                ) || ancestors.iter().any(|anc| {
                    let anc_resolved = state.local.graph.resolve_rename(anc);
                    (!*only || *include_partitions || publication_publishes_via_partition_root(p))
                        && table_matches_pub_object(
                            state,
                            name,
                            false,
                            *include_partitions,
                            publication_publishes_via_partition_root(p),
                            anc_resolved,
                        )
                }) =>
                {
                    columns
                        .as_ref()
                        .is_none_or(|cols| cols.iter().any(|c| c == col))
                }
                PublicationObjectFact::SchemaTables { schema, .. } => {
                    &resolved.schema == schema
                        || ancestors
                            .iter()
                            .any(|anc| &state.local.graph.resolve_rename(anc).schema == schema)
                }
                PublicationObjectFact::CurrentSchemaShorthand => {
                    resolved.schema == current_schema
                        || ancestors.iter().any(|anc| {
                            state.local.graph.resolve_rename(anc).schema == current_schema
                        })
                }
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::DropTable(_)
                | Mutation::Truncate(_)
                | Mutation::Rename(_)
                | Mutation::AlterPublication(_)
        ) || matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::AddColumn { .. }
                        | AlterTableActionMutation::DropColumn { .. }
                        | AlterTableActionMutation::RenameColumn { .. }
                        | AlterTableActionMutation::SetType { .. }
                        | AlterTableActionMutation::AttachPartition { .. }
                        | AlterTableActionMutation::DetachPartition { .. }
                )
        )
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
                let mut seen_targets: HashSet<ObjectId> = HashSet::new();
                for target in &trunc.targets {
                    let mut reached = vec![target.id.clone()];
                    if !target.only {
                        reached.extend(state.local.graph.partition_descendants(&target.id));
                    }
                    for tid in reached {
                        if !seen_targets.insert(tid.clone()) {
                            continue;
                        }
                        let Some(rel) = pre.relations.get(&tid) else {
                            continue;
                        };
                        if !is_replicated_table_candidate(rel) || rel.generation > 0 {
                            continue;
                        }
                        let pubs = table_publications(state, pre, &tid);
                        let trunc_pubs: Vec<_> = pubs
                            .into_iter()
                            .filter(|p| publication_publishes_op(p, "truncate"))
                            .collect();
                        if !trunc_pubs.is_empty() {
                            let is_direct_leaf =
                                tid == target.id && !partition_ancestors(state, &tid).is_empty();
                            let via_root = is_direct_leaf
                                && trunc_pubs
                                    .iter()
                                    .any(|p| publication_publishes_via_partition_root(p));
                            let (tier, reason) = if via_root {
                                (
                                    ViolationTier::Tier2,
                                    format!(
                                        "TRUNCATE on leaf partition '{}' is not replicated because publication has publish_via_partition_root = true, causing silent publisher/subscriber data divergence.",
                                        tid
                                    ),
                                )
                            } else {
                                (
                                    ViolationTier::Tier2,
                                    format!(
                                        "TRUNCATE on published table '{}' replicates TRUNCATE to logical replication subscribers (which fails if subscribers have un-truncated FK dependents).",
                                        tid
                                    ),
                                )
                            };
                            out.push(Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: tid.to_string(),
                                tier,
                                reason,
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!("{}_truncate_{}", Self::ID, tid)),
                                sql: None,
                            });
                        }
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
                let mut pubs = table_publications(state, pre, &rename.old_id);
                if rename.old_id.schema != rename.new_id.schema {
                    let current_schema = state.creation_schema().unwrap_or("public");
                    for pub_state in pre.publications.values() {
                        if pubs.iter().any(|p| p.name == pub_state.name) {
                            continue;
                        }
                        let matches_old_schema = match &pub_state.scope {
                            PublicationScope::AllTables { .. } => false,
                            PublicationScope::Explicit(objects) => {
                                objects.iter().any(|obj| match obj {
                                    PublicationObjectFact::SchemaTables { schema, .. } => {
                                        schema == &rename.old_id.schema
                                    }
                                    PublicationObjectFact::CurrentSchemaShorthand => {
                                        rename.old_id.schema == current_schema
                                    }
                                    _ => false,
                                })
                            }
                        };
                        if matches_old_schema {
                            pubs.push(pub_state);
                        }
                    }
                }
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
                    let ancestors = partition_ancestors(state, &rename.old_id);
                    let is_partitioned_parent = rel.partition_type.is_some();
                    let is_schema_move = rename.old_id.schema != rename.new_id.schema;
                    let current_schema = state.creation_schema().unwrap_or("public");
                    let any_pub_exposes_moved_table = pubs.iter().any(|p| {
                        let ancestor_included = ancestors
                            .iter()
                            .any(|anc| publication_includes_table(state, p, anc));
                        if !publication_publishes_via_partition_root(p) {
                            if !is_partitioned_parent {
                                true
                            } else if is_schema_move && !ancestor_included {
                                matches!(&p.scope, PublicationScope::Explicit(objs) if {
                                    let explicitly_named = objs.iter().any(|obj| {
                                        matches!(
                                            obj,
                                            PublicationObjectFact::Table { name, .. }
                                                if state.local.graph.resolve_rename(&state.resolve_relation_id(name))
                                                    == state.local.graph.resolve_rename(&rename.old_id)
                                        )
                                    });
                                    !explicitly_named
                                        && objs.iter().any(|obj| match obj {
                                            PublicationObjectFact::SchemaTables { schema, .. } => {
                                                schema == &rename.old_id.schema
                                            }
                                            PublicationObjectFact::CurrentSchemaShorthand => {
                                                rename.old_id.schema == current_schema
                                            }
                                            _ => false,
                                        })
                                })
                            } else {
                                false
                            }
                        } else {
                            !ancestor_included
                        }
                    });
                    if !any_pub_exposes_moved_table {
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
                // In PG 18, an explicit publication column list naming a stored generated
                // column publishes it even when publish_generated_columns = 'none'.
                let pub_replicates_stored_generated =
                    |p: &PublicationState, col_name: &str| -> bool {
                        if let PublicationScope::Explicit(objects) = &p.scope {
                            for obj in objects {
                                if let PublicationObjectFact::Table {
                                    name: tbl_name,
                                    columns: Some(col_list),
                                    ..
                                } = obj
                                {
                                    let obj_tid = state.resolve_relation_id(tbl_name);
                                    if state.local.graph.resolve_rename(&obj_tid)
                                        == state.local.graph.resolve_rename(&alter.id)
                                    {
                                        return col_list.iter().any(|c| c == col_name);
                                    }
                                }
                            }
                        }
                        publication_publishes_generated_stored(p)
                            && Self::column_is_replicated(state, &[p], &alter.id, col_name)
                    };
                let existing_col_is_unreplicated_generated = |col_name: &str| -> bool {
                    rel.columns
                        .iter()
                        .find(|c| c.name == col_name)
                        .is_some_and(|c| {
                            c.generated == Some(true)
                                && (state.pg_version().conservative_num() < 180_000
                                    || !pubs
                                        .iter()
                                        .any(|p| pub_replicates_stored_generated(p, col_name)))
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
                                    && pubs
                                        .iter()
                                        .any(|p| pub_replicates_stored_generated(p, name))
                            } else {
                                Self::column_is_replicated(state, &pubs, &alter.id, name)
                            };
                        if is_replicated {
                            let only_all_tables = !subscribed
                                && pubs
                                    .iter()
                                    .all(|p| matches!(p.scope, PublicationScope::AllTables { .. }));
                            let tier = if only_all_tables {
                                ViolationTier::Tier3
                            } else {
                                ViolationTier::Tier1
                            };
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, name),
                                tier,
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
                    AlterTableActionMutation::SetType {
                        column,
                        ty,
                        has_using,
                        using_is_identity_cast,
                        has_collation,
                    } => {
                        if !subscribed && existing_col_is_unreplicated_generated(column) {
                            return Vec::new();
                        }
                        if subscribed || Self::column_is_replicated(state, &pubs, &alter.id, column)
                        {
                            let only_all_tables = !subscribed
                                && pubs
                                    .iter()
                                    .all(|p| matches!(p.scope, PublicationScope::AllTables { .. }));
                            let is_safe_metadata_widening = (!*has_using || *using_is_identity_cast)
                                && !*has_collation
                                && rel
                                    .get_column(column)
                                    .and_then(|c| c.data_type.as_deref())
                                    .is_some_and(|old_ty| {
                                        crate::_internal::rules::destructive::TypeChangeRewriteRule::is_type_change_safe(
                                            old_ty,
                                            ty,
                                            state.pg_version().conservative_num(),
                                            state.builtin_types(),
                                            state.effective_timezone_is_utc(),
                                        )
                                    });
                            let tier = if only_all_tables && is_safe_metadata_widening {
                                ViolationTier::Tier3
                            } else {
                                ViolationTier::Tier2
                            };
                            vec![Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Table,
                                object_name: format!("{}.{}", alter.id, column),
                                tier,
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
            Mutation::AlterPublication(p) => {
                if context.result().is_noop() || context.result().is_conflict() {
                    return Vec::new();
                }
                let Some(pub_state) = pre.publications.get(&p.name) else {
                    return Vec::new();
                };
                let current_schema = state.creation_schema().unwrap_or("public");
                let describe_obj =
                    |obj: &PublicationObjectFact| -> Option<(ObjectKind, String, String)> {
                        match obj {
                            PublicationObjectFact::Table { name, .. } => {
                                let tid = state.resolve_relation_id(name);
                                let s = tid.to_string();
                                Some((ObjectKind::Table, s.clone(), format!("table '{s}'")))
                            }
                            PublicationObjectFact::SchemaTables { schema, .. } => Some((
                                ObjectKind::Schema,
                                schema.clone(),
                                format!("tables in schema '{schema}'"),
                            )),
                            PublicationObjectFact::CurrentSchemaShorthand => Some((
                                ObjectKind::Schema,
                                current_schema.to_string(),
                                format!("tables in schema '{current_schema}'"),
                            )),
                            PublicationObjectFact::Unknown => None,
                        }
                    };
                let mut out = Vec::new();
                match &p.action {
                    crate::_internal::analysis::facts::AlterPublicationActionFact::DropObjects(
                        removals,
                    ) => {
                        for obj in removals {
                            let Some((kind, obj_name, label)) = describe_obj(obj) else {
                                continue;
                            };
                            out.push(Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: kind,
                                object_name: obj_name.clone(),
                                tier: ViolationTier::Tier1,
                                reason: format!(
                                    "Removing {label} from publication '{}' stops replicating its changes to logical replication subscribers until subscriptions are updated.",
                                    p.name
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!(
                                    "{}_pub_drop_{}_{}",
                                    Self::ID,
                                    p.name,
                                    obj_name
                                )),
                                sql: None,
                            });
                        }
                    }
                    crate::_internal::analysis::facts::AlterPublicationActionFact::SetObjects(
                        PublicationScope::Explicit(new_objs),
                    ) => match &pub_state.scope {
                        PublicationScope::AllTables { .. } => {
                            out.push(Violation {
                                    source_range: None,
                                    rule_id: Self::ID,
                                    object_kind: ObjectKind::Publication,
                                    object_name: p.name.clone(),
                                    tier: ViolationTier::Tier1,
                                    reason: format!(
                                        "Replacing publication '{}' from FOR ALL TABLES to an explicit object list stops replicating all other tables to logical replication subscribers.",
                                        p.name
                                    ),
                                    recipe: Self::RECIPE,
                                    dedup_key: Some(format!(
                                        "{}_pub_set_narrow_all_{}",
                                        Self::ID,
                                        p.name
                                    )),
                                    sql: None,
                                });
                        }
                        PublicationScope::Explicit(old_objs) => {
                            let mut new_tables: std::collections::HashMap<
                                ObjectId,
                                (
                                    &Option<Vec<String>>,
                                    &Option<
                                        crate::_internal::analysis::facts::PublicationRowFilter,
                                    >,
                                ),
                            > = std::collections::HashMap::new();
                            let mut new_schemas: HashSet<String> = HashSet::new();
                            for obj in new_objs {
                                match obj {
                                    PublicationObjectFact::Table {
                                        name,
                                        columns,
                                        row_filter,
                                        ..
                                    } => {
                                        new_tables.insert(
                                            state
                                                .local
                                                .graph
                                                .resolve_rename(&state.resolve_relation_id(name))
                                                .clone(),
                                            (columns, row_filter),
                                        );
                                    }
                                    PublicationObjectFact::SchemaTables { schema, .. } => {
                                        new_schemas.insert(schema.clone());
                                    }
                                    PublicationObjectFact::CurrentSchemaShorthand => {
                                        new_schemas.insert(current_schema.to_string());
                                    }
                                    PublicationObjectFact::Unknown => {}
                                }
                            }
                            for old_obj in old_objs {
                                let retained = match old_obj {
                                    PublicationObjectFact::Table {
                                        name,
                                        columns: old_cols,
                                        row_filter: old_rf,
                                        ..
                                    } => {
                                        let tid = state
                                            .local
                                            .graph
                                            .resolve_rename(&state.resolve_relation_id(name))
                                            .clone();
                                        if let Some((new_cols, new_rf)) = new_tables.get(&tid) {
                                            let cols_removed = match (old_cols, *new_cols) {
                                                (Some(oc), Some(nc)) => {
                                                    oc.iter().any(|c| !nc.contains(c))
                                                }
                                                (None, Some(nc)) => {
                                                    pre.relations.get(&tid).is_none_or(|rel| {
                                                        rel.columns
                                                            .iter()
                                                            .any(|c| !nc.contains(&c.name))
                                                    })
                                                }
                                                _ => false,
                                            };
                                            if cols_removed || *new_rf != old_rf {
                                                let obj_name = tid.to_string();
                                                out.push(Violation {
                                                        source_range: None,
                                                        rule_id: Self::ID,
                                                        object_kind: ObjectKind::Table,
                                                        object_name: obj_name.clone(),
                                                        tier: ViolationTier::Tier2,
                                                        reason: format!(
                                                            "Changing column list or row filter for table '{obj_name}' in publication '{}' alters replicated data shape for existing subscribers.",
                                                            p.name
                                                        ),
                                                        recipe: Self::RECIPE,
                                                        dedup_key: Some(format!(
                                                            "{}_pub_set_filter_{}_{}",
                                                            Self::ID,
                                                            p.name,
                                                            obj_name
                                                        )),
                                                        sql: None,
                                                    });
                                            }
                                            true
                                        } else {
                                            new_schemas.contains(&tid.schema)
                                        }
                                    }
                                    PublicationObjectFact::SchemaTables { schema, .. } => {
                                        new_schemas.contains(schema)
                                    }
                                    PublicationObjectFact::CurrentSchemaShorthand => {
                                        new_schemas.contains(current_schema)
                                    }
                                    PublicationObjectFact::Unknown => true,
                                };
                                if retained {
                                    continue;
                                }
                                let Some((kind, obj_name, label)) = describe_obj(old_obj) else {
                                    continue;
                                };
                                out.push(Violation {
                                        source_range: None,
                                        rule_id: Self::ID,
                                        object_kind: kind,
                                        object_name: obj_name.clone(),
                                        tier: ViolationTier::Tier1,
                                        reason: format!(
                                            "Replacing publication '{}' object list removes {label}, stopping replication of its changes to logical replication subscribers.",
                                            p.name
                                        ),
                                        recipe: Self::RECIPE,
                                        dedup_key: Some(format!(
                                            "{}_pub_set_remove_{}_{}",
                                            Self::ID,
                                            p.name,
                                            obj_name
                                        )),
                                        sql: None,
                                    });
                            }
                        }
                    },
                    crate::_internal::analysis::facts::AlterPublicationActionFact::SetOptions(
                        options,
                    ) => {
                        let ops = ["insert", "update", "delete", "truncate"];
                        if let Some(new_pub_opt) = options
                            .iter()
                            .rev()
                            .find(|o| o.name.eq_ignore_ascii_case("publish"))
                        {
                            let new_ops: HashSet<String> = new_pub_opt
                                .value
                                .as_deref()
                                .unwrap_or("")
                                .split(',')
                                .map(|s| s.trim().trim_matches('\'').to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                                .collect();
                            let removed: Vec<&str> = ops
                                .iter()
                                .copied()
                                .filter(|op| {
                                    publication_publishes_op(pub_state, op)
                                        && !new_ops.contains(*op)
                                })
                                .collect();
                            if !removed.is_empty() {
                                out.push(Violation {
                                    source_range: None,
                                    rule_id: Self::ID,
                                    object_kind: ObjectKind::Publication,
                                    object_name: p.name.clone(),
                                    tier: ViolationTier::Tier1,
                                    reason: format!(
                                        "Updating publication '{}' publish option stops replicating {} operations to logical replication subscribers.",
                                        p.name,
                                        removed.join(", ")
                                    ),
                                    recipe: Self::RECIPE,
                                    dedup_key: Some(format!(
                                        "{}_pub_set_opts_publish_{}",
                                        Self::ID,
                                        p.name
                                    )),
                                    sql: None,
                                });
                            }
                        }
                        if let Some(new_gen_opt) = options
                            .iter()
                            .rev()
                            .find(|o| o.name.eq_ignore_ascii_case("publish_generated_columns"))
                            && publication_publishes_generated_stored(pub_state)
                            && new_gen_opt.value.as_deref().is_some_and(|v| {
                                v.trim().trim_matches('\'').eq_ignore_ascii_case("none")
                            })
                        {
                            out.push(Violation {
                                source_range: None,
                                rule_id: Self::ID,
                                object_kind: ObjectKind::Publication,
                                object_name: p.name.clone(),
                                tier: ViolationTier::Tier2,
                                reason: format!(
                                    "Setting publish_generated_columns = 'none' on publication '{}' stops replicating stored generated columns to logical replication subscribers.",
                                    p.name
                                ),
                                recipe: Self::RECIPE,
                                dedup_key: Some(format!(
                                    "{}_pub_set_opts_gen_{}",
                                    Self::ID,
                                    p.name
                                )),
                                sql: None,
                            });
                        }
                    }
                    _ => {}
                }
                out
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
    const RECIPE: &'static str = "Update or recreate the publication's row filter / column list before dropping the column so PostgreSQL neither rejects with 2BP01 nor evicts the table under CASCADE (emitting only a NOTICE).";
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
            AlterTableActionMutation::DropColumn { .. }
                | AlterTableActionMutation::SetType { .. }
                | AlterTableActionMutation::RenameColumn { .. }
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::DropColumn { .. }
                        | AlterTableActionMutation::RenameColumn { .. }
                        | AlterTableActionMutation::SetType { .. }
                )
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let state = context.state();
        if state.pg_version().conservative_num() < 150_000 {
            return Vec::new();
        }
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        let (name, is_set_type, is_rename, cascade) = match &alter.action {
            AlterTableActionMutation::DropColumn { name, cascade, .. } => {
                (name, false, false, *cascade)
            }
            AlterTableActionMutation::SetType { column, .. } => (column, true, false, false),
            AlterTableActionMutation::RenameColumn { from, .. } => (from, false, true, false),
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
                if is_rename {
                    // Renaming a column referenced only in a WHERE row filter (omitted from an
                    // explicit column list) does not break subscriber column mapping.
                    if let Some(pub_state) = pre.publications.get(pub_name)
                        && let PublicationScope::Explicit(objects) = &pub_state.scope
                    {
                        let mut found_obj = false;
                        let mut omitted_by_col_list = false;
                        for obj in objects {
                            if let PublicationObjectFact::Table {
                                name: tbl_name,
                                columns: Some(col_list),
                                ..
                            } = obj
                            {
                                let obj_tid = state.resolve_relation_id(tbl_name);
                                if state.local.graph.resolve_rename(&obj_tid)
                                    == state.local.graph.resolve_rename(tid)
                                {
                                    found_obj = true;
                                    if !col_list.iter().any(|c| c == name) {
                                        omitted_by_col_list = true;
                                    }
                                }
                            }
                        }
                        if found_obj && omitted_by_col_list {
                            return false;
                        }
                    }
                    return true;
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
                                        if row_filter.as_ref().is_some_and(|rf| {
                                            row_filter_might_reference_column(
                                                rf,
                                                &resolved_obj.name,
                                                name,
                                            )
                                        }) {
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
                            let omitted_by_col_list = is_rename
                                && columns
                                    .as_ref()
                                    .is_some_and(|cols| !cols.iter().any(|c| c == name));
                            let in_rf = !omitted_by_col_list
                                && row_filter.as_ref().is_some_and(|rf| {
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
                "Changing type of column '{}.{}' is rejected (SQLSTATE 0A000) because publication(s) {} reference it in a row filter.",
                alter.id, name, pub_list
            )
        } else if is_rename {
            format!(
                "Renaming column '{}.{}' affects publication(s) {} that reference it in a row filter or column list and can break subscriber synchronization.",
                alter.id, name, pub_list
            )
        } else if cascade {
            format!(
                "Dropping column '{}.{}' with CASCADE evicts table '{}' (or its partition) from publication(s) with only a NOTICE: {}.",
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
    const RECIPE: &'static str = "For publications publishing UPDATE or DELETE (PostgreSQL 15+), ensure every REPLICA IDENTITY column is included in the publication's column list and every row-filter column is part of the table's REPLICA IDENTITY (INSERT-only publications are exempt).";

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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreatePublication(_) | Mutation::AlterPublication(_)
        ) || matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::SetReplicaIdentity { .. }
                        | AlterTableActionMutation::AddPrimaryKeyConstraint { .. }
                        | AlterTableActionMutation::DropConstraint { .. }
                )
        )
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
    const RECIPE: &'static str = "Prefer REPLICA IDENTITY DEFAULT (with a primary key) or REPLICA IDENTITY USING INDEX <idx> instead of FULL on large tables to avoid full-tuple WAL amplification (PostgreSQL 16+ subscribers can use B-tree indexes, but publisher WAL bloat still applies).";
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

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn not_evaluated_cause(
        &self,
        context: &RuleContext<'_>,
    ) -> Option<crate::_internal::analysis::evidence::EvidenceCode> {
        let cause = context.result().unresolved_cause()?;
        if !context.state().baseline_is_available() {
            return None;
        }
        if let Mutation::AlterTable(alter) = context.mutation()
            && matches!(
                alter.action,
                AlterTableActionMutation::SetReplicaIdentity {
                    option: ReplicaIdentityMutation::Full,
                }
            )
            && !context.pre_state().relations.contains_key(&alter.id)
        {
            return Some(cause);
        }
        None
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: ReplicaIdentityMutation::Full,
                    }
                )
        )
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
            if context.state().baseline_is_available() || alter.id.schema == "pg_temp" {
                return Vec::new();
            }
            let t1 = context.config().rule_tier1_threshold(Self::ID);
            let t2 = context.config().rule_tier2_threshold(Self::ID);
            let rows_for_tier = context.config().default_rows;
            let tier = if rows_for_tier >= t1 {
                ViolationTier::Tier1
            } else if rows_for_tier >= t2 {
                ViolationTier::Tier2
            } else {
                ViolationTier::Tier3
            };
            return vec![Violation {
                source_range: None,
                rule_id: Self::ID,
                object_kind: ObjectKind::Table,
                object_name: alter.id.to_string(),
                tier,
                reason: format!(
                    "Setting REPLICA IDENTITY FULL on table '{}' logs entire before-images to WAL (amplifying WAL volume, especially with wide/TOASTed columns) and can force sequential scans on logical replication subscribers.{}",
                    alter.id,
                    crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                ),
                recipe: Self::RECIPE,
                dedup_key: None,
                sql: None,
            }];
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
                    && child_rel.partition_type.is_none()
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateSubscription(_)
                | Mutation::AlterSubscription(_)
                | Mutation::DropSubscription(_)
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if matches!(
            context.result(),
            crate::_internal::analysis::state::MutationResult::NoOp
        ) || (context.result().is_conflict()
            && !context.result().is_concurrent_transaction_conflict())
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
    const RECIPE: &'static str = "Drop or alter downstream subscriptions before dropping the upstream publication so subscribers do not stall on missing publications, and remove unused replication slots separately if disconnected.";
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
                || (state.capability_bits & crate::_internal::db::cache::CAPABILITY_SUB_RELS) == 0
                || !state.baseline_has_coverage(
                    crate::_internal::db::cache::CatalogFamily::Subscriptions,
                ))
        {
            return Some(EvidenceCode::CatalogCoverageIncomplete);
        }
        None
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::DropPublication(_))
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
                .filter_map(|sub_name| {
                    state
                        .local
                        .subscription_baseline_names
                        .get(*sub_name)
                        .and_then(|base| state.subscription_relations.get(base))
                })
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
    const RECIPE: &'static str = "PostgreSQL logical replication does not synchronize sequence state unless PostgreSQL 19+ FOR ALL SEQUENCES is configured. Plan explicit `setval()` / sequence synchronization during cutover (or add FOR ALL SEQUENCES on PG 19+).";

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
                    let ancestors = partition_ancestors(state, tid);
                    if is_replicated_table_candidate(rel)
                        && !except_matches_table(state, except, tid, &ancestors)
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

    fn has_unreplicated_seq_publication(
        state: &AnalysisState,
        pre: &PreState,
        table_id: &ObjectId,
    ) -> bool {
        let is_pg19_plus = state.pg_version().conservative_num() >= 190_000;
        table_publications(state, pre, table_id)
            .into_iter()
            .any(|pub_state| !(is_pg19_plus && pub_state.all_sequences))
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        fn is_serial_type(ty: Option<&str>) -> bool {
            ty.is_some_and(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "serial" | "serial4" | "bigserial" | "serial8" | "smallserial" | "serial2"
                )
            })
        }
        match mutation {
            Mutation::CreatePublication(_)
            | Mutation::AlterPublication(_)
            | Mutation::AlterSequence(_) => true,
            Mutation::CreateSequence(cs) => cs.owned_by.is_some(),
            Mutation::CreateTable(ct) => {
                ct.persistence
                    == crate::_internal::analysis::mutations::PersistenceMutation::Permanent
                    && ct
                        .columns
                        .iter()
                        .any(|c| c.identity_sequence.is_some() || is_serial_type(c.ty.as_deref()))
            }
            Mutation::AlterTable(alter) => match &alter.action {
                AlterTableActionMutation::AddColumn {
                    ty,
                    identity_sequence,
                    ..
                } => identity_sequence.is_some() || is_serial_type(ty.as_deref()),
                AlterTableActionMutation::AddIdentity { .. } => true,
                _ => false,
            },
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let state = context.state();
        let is_pg19_plus = state.pg_version().conservative_num() >= 190_000;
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
                if !Self::has_unreplicated_seq_publication(state, pre, check_tid) {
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
                if !Self::has_unreplicated_seq_publication(state, pre, tid) {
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
                if !Self::has_unreplicated_seq_publication(state, pre, tid) {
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
                if !Self::has_unreplicated_seq_publication(state, pre, &alter.id) {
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
                if is_pg19_plus && p.all_sequences {
                    return Vec::new();
                }
                let tables = Self::collect_scope_tables(state, pre, &p.scope);
                Self::emit_for_tables(&p.name, pre, tables)
            }
            Mutation::AlterPublication(p) => {
                let pub_replicates_sequences = is_pg19_plus
                    && match state.local.publications.get(&p.name) {
                        Some(
                            crate::_internal::model::replication::PublicationOverlay::Present(ps),
                        ) => ps.all_sequences,
                        _ => pre
                            .publications
                            .get(&p.name)
                            .is_some_and(|ps| ps.all_sequences),
                    };
                if pub_replicates_sequences {
                    return Vec::new();
                }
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

// ============================================================================
// 10. failover-slot-wal-retention (opt-in)
// ============================================================================
pub(crate) struct FailoverSlotWalRetentionRule;

impl FailoverSlotWalRetentionRule {
    fn enables_failover(params: &[crate::_internal::analysis::facts::AttributeFact]) -> bool {
        params.iter().rev().find_map(|p| {
            if !p.key().eq_ignore_ascii_case("failover") {
                return None;
            }
            match p.value.as_deref() {
                None => Some(true),
                Some(v) => Some(matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "true" | "t" | "1" | "on" | "yes"
                )),
            }
        }) == Some(true)
    }
}

impl Rule for FailoverSlotWalRetentionRule {
    fn id(&self) -> &'static str {
        "failover-slot-wal-retention"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Ensure max_slot_wal_keep_size and synchronized_standby_slots are configured before enabling failover = true on a logical replication subscription so lagging standbys cannot exhaust primary WAL disk."
    }

    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::CreateSubscription(_) | Mutation::AlterSubscription(_)
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        let (sub_name, params) = match context.mutation() {
            Mutation::CreateSubscription(cs) => {
                let Some(params) = cs.params.as_deref() else {
                    return Vec::new();
                };
                (cs.name.as_deref().unwrap_or("<subscription>"), params)
            }
            Mutation::AlterSubscription(asub) => {
                let Some(params) = asub.action.params() else {
                    return Vec::new();
                };
                (asub.name.as_str(), params)
            }
            _ => return Vec::new(),
        };
        if !Self::enables_failover(params) {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Subscription,
            object_name: sub_name.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "Enabling failover = true on subscription '{}' retains primary WAL until synchronized standby failover slots advance, risking disk exhaustion if a standby falls behind",
                sub_name
            ),
            recipe: self.recipe(),
            dedup_key: Some(format!("{}_{}", self.id(), sub_name)),
            sql: None,
        }]
    }
}
