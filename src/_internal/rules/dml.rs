//! DML safety and performance rules (`unbounded-dml`, `unindexed-dml-scan`,
//! `unindexed-fk-cascade-scan`, `cascading-delete-blast-radius`, `dml-after-access-exclusive-lock`).

use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::facts::{DmlConflictActionFact, DmlKind, DmlMergeActionFact};
use crate::_internal::analysis::graph::DependencyKind;
use crate::_internal::analysis::mutations::{AlterTableActionMutation, Mutation};
use crate::_internal::analysis::transaction::StateChange;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::index::IndexPredicate;
use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{
    BASELINE_STATS_CAPABILITIES, Rule, RuleCapability, RuleContext, TransitionRecord,
};
use std::collections::{HashSet, VecDeque};

const DML_TOPOLOGY_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::BaselineRelations,
    RuleCapability::CatalogDependencies,
    RuleCapability::RowStatistics,
];

const DML_TRANSACTION_CAPABILITIES: &[RuleCapability] = &[
    RuleCapability::BaselineRelations,
    RuleCapability::RowStatistics,
    RuleCapability::TransactionState,
];

fn normalize_conjunct(expr: &ExprIr) -> ExprIr {
    match expr {
        ExprIr::BinaryOp { left, op, right } if op == "=" => {
            if let (ExprIr::ColumnRef(col), ExprIr::Literal(lit)) = (left.as_ref(), right.as_ref())
            {
                if lit.eq_ignore_ascii_case("true") {
                    return ExprIr::ColumnRef(col.clone());
                }
                if lit.eq_ignore_ascii_case("false") {
                    return ExprIr::UnaryOp {
                        op: "NOT".to_string(),
                        expr: Box::new(ExprIr::ColumnRef(col.clone())),
                    };
                }
            }
            if let (ExprIr::Literal(lit), ExprIr::ColumnRef(col)) = (left.as_ref(), right.as_ref())
            {
                if lit.eq_ignore_ascii_case("true") {
                    return ExprIr::ColumnRef(col.clone());
                }
                if lit.eq_ignore_ascii_case("false") {
                    return ExprIr::UnaryOp {
                        op: "NOT".to_string(),
                        expr: Box::new(ExprIr::ColumnRef(col.clone())),
                    };
                }
            }
            expr.clone()
        }
        _ => expr.clone(),
    }
}

fn collect_and_conjuncts(expr: &ExprIr, out: &mut Vec<ExprIr>) {
    match expr {
        ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("AND") => {
            collect_and_conjuncts(left, out);
            collect_and_conjuncts(right, out);
        }
        other => out.push(normalize_conjunct(other)),
    }
}

fn query_where_implies_index_predicate(
    where_ir: Option<&ExprIr>,
    index_predicate: &IndexPredicate,
) -> bool {
    match index_predicate {
        IndexPredicate::None => true,
        IndexPredicate::Opaque => false,
        IndexPredicate::Parsed(idx_expr) | IndexPredicate::Catalog(idx_expr) => {
            let Some(where_expr) = where_ir else {
                return false;
            };
            let mut query_conjuncts = Vec::new();
            collect_and_conjuncts(where_expr, &mut query_conjuncts);
            let mut idx_conjuncts = Vec::new();
            collect_and_conjuncts(idx_expr, &mut idx_conjuncts);
            !idx_conjuncts.is_empty() && idx_conjuncts.iter().all(|ic| query_conjuncts.contains(ic))
        }
    }
}

fn strip_ir_casts(mut expr: &ExprIr) -> &ExprIr {
    while let ExprIr::Cast { expr: inner, .. } = expr {
        expr = inner;
    }
    expr
}

fn column_ref_tail(raw: &str) -> &str {
    raw.rsplit('.').next().unwrap_or(raw)
}

fn where_is_provably_nonselective_on_target(
    expr: &ExprIr,
    target_cols: &[String],
    rel: Option<&crate::_internal::model::relation::RelationState>,
) -> bool {
    match strip_ir_casts(expr) {
        ExprIr::Literal(lit) => {
            !lit.trim().eq_ignore_ascii_case("false") && !lit.trim().eq_ignore_ascii_case("null")
        }
        ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("AND") => {
            where_is_provably_nonselective_on_target(left, target_cols, rel)
                && where_is_provably_nonselective_on_target(right, target_cols, rel)
        }
        ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("OR") => {
            where_is_provably_nonselective_on_target(left, target_cols, rel)
                || where_is_provably_nonselective_on_target(right, target_cols, rel)
        }
        ExprIr::BinaryOp { left, op, right }
            if matches!(
                op.to_ascii_uppercase().as_str(),
                "=" | ">=" | "<=" | "IS NOT DISTINCT FROM"
            ) && strip_ir_casts(left) == strip_ir_casts(right) =>
        {
            true
        }
        ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("IS NOT") => {
            if let ExprIr::ColumnRef(c) = strip_ir_casts(left)
                && matches!(
                    strip_ir_casts(right),
                    ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("null")
                )
            {
                let tail = column_ref_tail(c);
                rel.and_then(|r| r.get_column(tail))
                    .is_some_and(|col| !col.is_nullable)
            } else {
                false
            }
        }
        ExprIr::FunctionCall { name, args }
            if (name.eq_ignore_ascii_case("NOTNULL")
                || name.eq_ignore_ascii_case("<notnull>")
                || name.eq_ignore_ascii_case("IS NOT NULL"))
                && args.len() == 1 =>
        {
            if let ExprIr::ColumnRef(c) = strip_ir_casts(&args[0]) {
                let tail = column_ref_tail(c);
                rel.and_then(|r| r.get_column(tail))
                    .is_some_and(|col| !col.is_nullable)
            } else {
                false
            }
        }
        other => other
            .referenced_columns()
            .is_some_and(|cols| !target_cols.iter().any(|tc| cols.contains(tc))),
    }
}

pub(crate) struct UnboundedDmlRule;

impl Rule for UnboundedDmlRule {
    fn id(&self) -> &'static str {
        "unbounded-dml"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Add a selective WHERE clause or batch the UPDATE/DELETE across primary-key ranges outside the migration transaction."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluates_when_unresolved(&self, _transition: &TransitionRecord<'_>) -> bool {
        true
    }

    /// Flags `UPDATE` and `DELETE` statements without a `WHERE` clause (or `FROM`/`USING` join) on non-empty tables.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        if !matches!(dml.kind, DmlKind::Update | DmlKind::Delete) || dml.where_is_const_false {
            return Vec::new();
        }
        let rel = context.pre_state().relations.get(&dml.target_id);
        let has_selective_target_where = dml.has_where
            && !dml.predicate_target_columns.is_empty()
            && !dml.where_expr_ir.as_ref().is_some_and(|expr| {
                where_is_provably_nonselective_on_target(expr, &dml.predicate_target_columns, rel)
            });
        if has_selective_target_where {
            return Vec::new();
        }
        if rel.is_some_and(|r| r.generation > 0 || r.persistence == Persistence::Temporary) {
            return Vec::new();
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let (tier, row_desc) = match rel.and_then(|r| r.estimated_rows) {
            Some(rows) if rows >= tier1 => (ViolationTier::Tier1, format!("~{rows} rows")),
            Some(rows) if rows >= tier2 => (ViolationTier::Tier2, format!("~{rows} rows")),
            Some(rows) => {
                let tier = if dml.kind == DmlKind::Delete && rows > 0 {
                    ViolationTier::Tier2
                } else {
                    ViolationTier::Tier3
                };
                (tier, format!("~{rows} rows"))
            }
            None => (ViolationTier::Tier1, "unknown row count".to_string()),
        };

        let op = match dml.kind {
            DmlKind::Update => "UPDATE",
            DmlKind::Delete => "DELETE",
            _ => unreachable!(),
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier,
            reason: format!(
                "Unbounded {op} without a target WHERE predicate on table \"{}\" ({row_desc}) locks and rewrites or deletes every tuple in one transaction",
                dml.target_id
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct UnindexedDmlScanRule;

impl UnindexedDmlScanRule {
    fn where_or_has_unindexed_branch(
        expr: &ExprIr,
        supported_index_cols: &HashSet<String>,
    ) -> bool {
        match strip_ir_casts(expr) {
            ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("OR") => {
                !Self::branch_uses_supported_index(left, supported_index_cols)
                    || !Self::branch_uses_supported_index(right, supported_index_cols)
            }
            ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("AND") => {
                Self::where_or_has_unindexed_branch(left, supported_index_cols)
                    && Self::where_or_has_unindexed_branch(right, supported_index_cols)
            }
            _ => false,
        }
    }

    fn branch_uses_supported_index(expr: &ExprIr, supported_index_cols: &HashSet<String>) -> bool {
        match strip_ir_casts(expr) {
            ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("OR") => {
                Self::branch_uses_supported_index(left, supported_index_cols)
                    && Self::branch_uses_supported_index(right, supported_index_cols)
            }
            ExprIr::BinaryOp { left, op, right } if op.eq_ignore_ascii_case("AND") => {
                Self::branch_uses_supported_index(left, supported_index_cols)
                    || Self::branch_uses_supported_index(right, supported_index_cols)
            }
            other => {
                let mut cols = Vec::new();
                Self::collect_column_tails(other, &mut cols);
                cols.iter().any(|col| supported_index_cols.contains(*col))
            }
        }
    }

    fn collect_column_tails<'a>(expr: &'a ExprIr, out: &mut Vec<&'a str>) {
        match expr {
            ExprIr::ColumnRef(c) => out.push(column_ref_tail(c)),
            ExprIr::Cast { expr: inner, .. } | ExprIr::UnaryOp { expr: inner, .. } => {
                Self::collect_column_tails(inner, out)
            }
            ExprIr::BinaryOp { left, right, .. } => {
                Self::collect_column_tails(left, out);
                Self::collect_column_tails(right, out);
            }
            ExprIr::FunctionCall { args, .. } => {
                for a in args {
                    Self::collect_column_tails(a, out);
                }
            }
            _ => {}
        }
    }
}

impl Rule for UnindexedDmlScanRule {
    fn id(&self) -> &'static str {
        "unindexed-dml-scan"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Create a supporting index CONCURRENTLY on the filter column(s) before running bulk UPDATE/DELETE/MERGE statements on large tables."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    /// Flags `UPDATE`, `DELETE`, and `MERGE` statements whose `WHERE` filter columns are not covered
    /// by any usable index on a large or pre-existing table.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        if !matches!(dml.kind, DmlKind::Update | DmlKind::Delete | DmlKind::Merge)
            || dml.predicate_target_columns.is_empty()
        {
            return Vec::new();
        }
        let Some(rel) = context.pre_state().relations.get(&dml.target_id) else {
            return Vec::new();
        };
        if rel.generation > 0 || rel.persistence == Persistence::Temporary {
            return Vec::new();
        }
        let Some(rows) = rel.estimated_rows else {
            return Vec::new();
        };
        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        if rows < tier2 {
            return Vec::new();
        }

        let pred_set: HashSet<&str> = dml
            .predicate_target_columns
            .iter()
            .map(String::as_str)
            .collect();
        let target_cols: HashSet<&str> = rel.columns.iter().map(|c| c.name.as_str()).collect();
        // A column wrapped in a cast (e.g. `id::text = '42'`) or function call (`abs(id) = 42`)
        // cannot use a plain column B-tree index; only bare column references are sargable.
        // In multi-table DML (`DELETE ... USING` / `UPDATE ... FROM`), join predicates like
        // `events.user_id = u.id` compare a target column against a joined relation's column
        // (represented as `<field>(ColumnRef("u"), Literal("id"))` after target-alias
        // normalization) and CAN use an index on `events.user_id` via nested-loop / index join.
        fn expr_has_target_column_ref(
            expr: &crate::_internal::analysis::expr_ir::ExprIr,
            target_cols: &HashSet<&str>,
            has_from_or_using: bool,
        ) -> bool {
            use crate::_internal::analysis::expr_ir::ExprIr;
            match expr {
                ExprIr::ColumnRef(c) => {
                    if has_from_or_using && !target_cols.is_empty() {
                        target_cols.contains(c.as_str())
                    } else {
                        true
                    }
                }
                ExprIr::FunctionCall { name, args } if name == "<field>" => {
                    // Target table qualifiers were already stripped by `normalize_target_qualifier`.
                    // A remaining `<field>` is only a target-table reference if its base is itself
                    // a composite column of the target table (e.g. `(target_col).field`).
                    args.first().is_some_and(|base| match base {
                        ExprIr::ColumnRef(c) => target_cols.contains(c.as_str()),
                        other => expr_has_target_column_ref(other, target_cols, has_from_or_using),
                    })
                }
                ExprIr::BinaryOp { left, right, .. } => {
                    expr_has_target_column_ref(left, target_cols, has_from_or_using)
                        || expr_has_target_column_ref(right, target_cols, has_from_or_using)
                }
                ExprIr::UnaryOp { expr, .. } | ExprIr::Cast { expr, .. } => {
                    expr_has_target_column_ref(expr, target_cols, has_from_or_using)
                }
                ExprIr::FunctionCall { args, .. } => args
                    .iter()
                    .any(|a| expr_has_target_column_ref(a, target_cols, has_from_or_using)),
                ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => false,
            }
        }
        fn collect_bare_sargable_cols(
            expr: &crate::_internal::analysis::expr_ir::ExprIr,
            target_cols: &HashSet<&str>,
            has_from_or_using: bool,
            out: &mut HashSet<String>,
            prefix_like_out: &mut HashSet<String>,
        ) {
            use crate::_internal::analysis::expr_ir::ExprIr;
            match expr {
                ExprIr::BinaryOp { op, left, right } => {
                    let op_up = op.trim().to_ascii_uppercase();
                    if matches!(op_up.as_str(), "AND" | "OR") {
                        collect_bare_sargable_cols(
                            left,
                            target_cols,
                            has_from_or_using,
                            out,
                            prefix_like_out,
                        );
                        collect_bare_sargable_cols(
                            right,
                            target_cols,
                            has_from_or_using,
                            out,
                            prefix_like_out,
                        );
                    } else if op_up == "LIKE" {
                        // Leading-wildcard LIKE ('%x', '_x') is never B-tree sargable.
                        // Anchored prefix LIKE ('abc%') requires pattern_ops or C/POSIX collation.
                        if let (ExprIr::ColumnRef(c), ExprIr::Literal(lit)) =
                            (left.as_ref(), right.as_ref())
                        {
                            let unquoted = lit
                                .trim()
                                .strip_prefix('\'')
                                .and_then(|s| s.strip_suffix('\''))
                                .unwrap_or("");
                            if !unquoted.is_empty()
                                && !unquoted.starts_with('%')
                                && !unquoted.starts_with('_')
                            {
                                prefix_like_out.insert(c.clone());
                            }
                        }
                    } else if matches!(
                        op_up.as_str(),
                        "=" | "<" | "<=" | ">" | ">=" | "IN" | "BETWEEN" | "IS" | "IS NOT"
                    ) {
                        // Same-table column-to-column comparisons (e.g. `id = val`, `val = val + 0`)
                        // cannot use a single-table B-tree index scan, whereas join predicates
                        // against a `FROM`/`USING` relation column can.
                        if let ExprIr::ColumnRef(c) = left.as_ref()
                            && !expr_has_target_column_ref(right, target_cols, has_from_or_using)
                        {
                            out.insert(c.clone());
                        }
                        if let ExprIr::ColumnRef(c) = right.as_ref()
                            && !expr_has_target_column_ref(left, target_cols, has_from_or_using)
                        {
                            out.insert(c.clone());
                        }
                    }
                    // ILIKE, arithmetic (+, -, *, /), inequality (<>, !=), and IS DISTINCT FROM are not B-tree sargable.
                }
                ExprIr::FunctionCall { name, args } if name == "<between>" && args.len() == 3 => {
                    if let ExprIr::ColumnRef(c) = &args[0]
                        && !expr_has_target_column_ref(&args[1], target_cols, has_from_or_using)
                        && !expr_has_target_column_ref(&args[2], target_cols, has_from_or_using)
                    {
                        out.insert(c.clone());
                    }
                }
                ExprIr::UnaryOp { op, expr } => {
                    let op_up = op.trim().to_ascii_uppercase();
                    if matches!(
                        op_up.as_str(),
                        "IS NULL" | "IS NOT NULL" | "IS TRUE" | "IS FALSE"
                    ) && let ExprIr::ColumnRef(c) = expr.as_ref()
                    {
                        out.insert(c.clone());
                    } else if op_up == "NOT"
                        && let ExprIr::BinaryOp {
                            op: inner_op,
                            left,
                            right,
                        } = expr.as_ref()
                        && matches!(inner_op.trim(), "<" | "<=" | ">" | ">=")
                    {
                        // PostgreSQL normalizes `NOT (col < x)` etc. to the inverse
                        // B-tree sargable range operator (`col >= x`), while `NOT (col = x)`
                        // becomes non-sargable `<>`.
                        if let ExprIr::ColumnRef(c) = left.as_ref()
                            && !expr_has_target_column_ref(right, target_cols, has_from_or_using)
                        {
                            out.insert(c.clone());
                        }
                        if let ExprIr::ColumnRef(c) = right.as_ref()
                            && !expr_has_target_column_ref(left, target_cols, has_from_or_using)
                        {
                            out.insert(c.clone());
                        }
                    }
                }
                ExprIr::ColumnRef(c) => {
                    out.insert(c.clone());
                }
                ExprIr::Cast { .. }
                | ExprIr::FunctionCall { .. }
                | ExprIr::Literal(_)
                | ExprIr::Sentinel(_)
                | ExprIr::Omitted => {}
            }
        }
        let mut prefix_like_cols: HashSet<String> = HashSet::new();
        let sargable_cols: Option<HashSet<String>> = dml.where_expr_ir.as_ref().map(|ir| {
            let mut s = HashSet::new();
            collect_bare_sargable_cols(
                ir,
                &target_cols,
                dml.has_from_or_using,
                &mut s,
                &mut prefix_like_cols,
            );
            s
        });
        let key_supports_prefix_like = |key: &crate::_internal::model::index::IndexKey| -> bool {
            let has_pattern_ops = matches!(
                &key.opclass,
                crate::_internal::model::index::KeyOpclass::Explicit(name)
                    if name.name.to_ascii_lowercase().contains("pattern_ops")
            );
            let has_c_collation = matches!(
                &key.collation,
                crate::_internal::model::index::KeyCollation::Resolved(name)
                    if name.name.eq_ignore_ascii_case("C") || name.name.eq_ignore_ascii_case("POSIX")
            );
            has_pattern_ops || has_c_collation
        };
        let col_is_sargable_for_key =
            |col: &str, key: Option<&crate::_internal::model::index::IndexKey>| -> bool {
                if !pred_set.contains(col) {
                    return false;
                }
                if sargable_cols.as_ref().is_none_or(|s| s.contains(col)) {
                    return true;
                }
                prefix_like_cols.contains(col) && key.is_some_and(key_supports_prefix_like)
            };

        let mut supported_index_cols: HashSet<String> = HashSet::new();
        for edge in &context.pre_state().indexes {
            if edge.referenced != dml.target_id {
                continue;
            }
            let DependencyKind::IndexOnRelation {
                definition,
                dependency_columns,
                ..
            } = &edge.kind
            else {
                continue;
            };
            if !definition.is_usable() && !definition.unestablished {
                continue;
            }
            if !query_where_implies_index_predicate(
                dml.where_expr_ir.as_ref(),
                &definition.predicate,
            ) {
                continue;
            }
            let key_names = definition.key_column_names();
            if let Some(first_key) = key_names.first()
                && col_is_sargable_for_key(first_key.as_str(), definition.keys.first())
            {
                supported_index_cols.insert(first_key.clone());
            }
            if key_names.len() == 2
                && definition
                    .method
                    .as_deref()
                    .unwrap_or("btree")
                    .eq_ignore_ascii_case("btree")
                && col_is_sargable_for_key(key_names[1].as_str(), definition.keys.get(1))
            {
                supported_index_cols.insert(key_names[1].clone());
            }
            let is_non_btree = definition
                .method
                .as_deref()
                .is_some_and(|m| !m.eq_ignore_ascii_case("btree"));
            let where_calls_fn = dml.where_expr_ir.as_ref().is_some_and(|expr| {
                fn has_fn_call(e: &crate::_internal::analysis::expr_ir::ExprIr) -> bool {
                    match e {
                        crate::_internal::analysis::expr_ir::ExprIr::FunctionCall { .. } => true,
                        crate::_internal::analysis::expr_ir::ExprIr::BinaryOp {
                            left,
                            right,
                            ..
                        } => has_fn_call(left) || has_fn_call(right),
                        crate::_internal::analysis::expr_ir::ExprIr::UnaryOp { expr, .. }
                        | crate::_internal::analysis::expr_ir::ExprIr::Cast { expr, .. } => {
                            has_fn_call(expr)
                        }
                        _ => false,
                    }
                }
                has_fn_call(expr)
            });
            if is_non_btree || (definition.has_expression_keys() && where_calls_fn) {
                for c in dependency_columns {
                    if pred_set.contains(c.as_str()) {
                        supported_index_cols.insert(c.clone());
                    }
                }
            }
        }
        let or_branch_unindexed = dml
            .where_expr_ir
            .as_ref()
            .is_some_and(|w| Self::where_or_has_unindexed_branch(w, &supported_index_cols));
        let has_supporting_index = !supported_index_cols.is_empty() && !or_branch_unindexed;

        if has_supporting_index {
            return Vec::new();
        }

        let tier = if rows >= tier1 {
            ViolationTier::Tier1
        } else {
            ViolationTier::Tier2
        };
        let op = match dml.kind {
            DmlKind::Update => "UPDATE",
            DmlKind::Delete => "DELETE",
            DmlKind::Merge => "MERGE",
            DmlKind::Insert => unreachable!(),
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier,
            reason: format!(
                "{op} predicate on table \"{}\" (~{rows} rows) references only unindexed column(s) ({}), forcing a full sequential scan",
                dml.target_id,
                dml.predicate_target_columns.join(", ")
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct UnindexedFkCascadeScanRule;

impl Rule for UnindexedFkCascadeScanRule {
    fn id(&self) -> &'static str {
        "unindexed-fk-cascade-scan"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Create an index CONCURRENTLY on the referencing child table's foreign-key column(s) before deleting from or updating referenced key columns on the parent table."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        DML_TOPOLOGY_CAPABILITIES
    }

    /// Flags `DELETE` (and primary/unique key `UPDATE`) statements on a parent table when a referencing
    /// child table's foreign key columns lack a supporting index, forcing a sequential scan per deleted row.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };

        let mut updated_cols: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let is_delete = (dml.kind == DmlKind::Delete && !dml.where_is_const_false)
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Delete));
        if dml.kind == DmlKind::Update && !dml.where_is_const_false {
            for a in &dml.assignments {
                for c in &a.columns {
                    updated_cols.insert(c.name.clone());
                }
            }
        }
        if let Some(oc) = &dml.on_conflict
            && let DmlConflictActionFact::DoUpdate {
                assignments,
                where_is_const_false,
                ..
            } = &oc.action
            && !where_is_const_false
        {
            for a in assignments {
                for c in &a.columns {
                    updated_cols.insert(c.name.clone());
                }
            }
        }
        for action in &dml.merge_actions {
            if let DmlMergeActionFact::Update { assignments } = action {
                for a in assignments {
                    for c in &a.columns {
                        updated_cols.insert(c.name.clone());
                    }
                }
            }
        }
        if !is_delete && updated_cols.is_empty() {
            return Vec::new();
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let mut violations = Vec::new();
        let mut visited_states =
            HashSet::from([(dml.target_id.clone(), is_delete, updated_cols.clone())]);
        let mut emitted_fks: HashSet<(ObjectId, Option<String>, Vec<String>)> = HashSet::new();
        let mut parent_queue = VecDeque::from([(dml.target_id.clone(), is_delete, updated_cols)]);

        while let Some((parent_id, parent_is_delete, parent_updated_cols)) =
            parent_queue.pop_front()
        {
            for edge in context.state().local.graph.edges() {
                if edge.referenced != parent_id {
                    continue;
                }
                let DependencyKind::ForeignKey {
                    constraint_name,
                    from_columns,
                    to_columns,
                    ..
                } = &edge.kind
                else {
                    continue;
                };
                if from_columns.is_empty() {
                    continue;
                }
                let touches_updated_key = to_columns.is_empty()
                    || to_columns
                        .iter()
                        .any(|tc| parent_updated_cols.contains(tc.as_str()));
                if !parent_is_delete && !touches_updated_key {
                    continue;
                }

                let child_id = &edge.dependent;
                let Some(child_rel) = context.pre_state().relations.get(child_id) else {
                    continue;
                };

                if parent_is_delete
                    && let Some(cname) = constraint_name
                    && child_rel.on_delete_cascade_fks.contains(cname)
                {
                    let next_state = (child_id.clone(), true, std::collections::BTreeSet::new());
                    if visited_states.insert(next_state.clone()) {
                        parent_queue.push_back(next_state);
                    }
                }

                if touches_updated_key
                    && !parent_updated_cols.is_empty()
                    && let Some(cname) = constraint_name
                    && child_rel.on_update_cascade_fks.contains(cname)
                {
                    let next_cols: std::collections::BTreeSet<String> =
                        from_columns.iter().cloned().collect();
                    let next_state = (child_id.clone(), false, next_cols);
                    if visited_states.insert(next_state.clone()) {
                        parent_queue.push_back(next_state);
                    }
                }

                let Some(child_rows) = child_rel.estimated_rows else {
                    continue;
                };
                if child_rows < tier2 {
                    continue;
                }
                if !emitted_fks.insert((
                    child_id.clone(),
                    constraint_name.clone(),
                    from_columns.clone(),
                )) {
                    continue;
                }

                let fk_col_set: HashSet<&str> = from_columns.iter().map(String::as_str).collect();
                let child_has_fk_index = context.pre_state().indexes.iter().any(|idx_edge| {
                    if &idx_edge.referenced != child_id {
                        return false;
                    }
                    let DependencyKind::IndexOnRelation { definition, .. } = &idx_edge.kind else {
                        return false;
                    };
                    if (!definition.is_usable() && !definition.unestablished)
                        || definition.has_predicate()
                    {
                        return false;
                    }
                    if definition.keys.len() < fk_col_set.len() {
                        return false;
                    }
                    let Some(prefix_set) = definition
                        .keys
                        .iter()
                        .take(fk_col_set.len())
                        .map(|key| key.kind.as_column())
                        .collect::<Option<HashSet<&str>>>()
                    else {
                        return false;
                    };
                    prefix_set == fk_col_set
                });

                if !child_has_fk_index {
                    let tier = if child_rows >= tier1 {
                        ViolationTier::Tier1
                    } else {
                        ViolationTier::Tier2
                    };
                    let fk_label = constraint_name
                        .as_deref()
                        .map(|n| format!(" (constraint \"{n}\")"))
                        .unwrap_or_default();
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: child_id.to_string(),
                        tier,
                        reason: format!(
                            "Modifying parent table \"{parent_id}\" triggers a foreign-key check on child table \"{child_id}\"{fk_label} (~{child_rows} rows) whose referencing column(s) ({}) have no supporting index",
                            from_columns.join(", ")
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
}

pub(crate) struct CascadingDeleteBlastRadiusRule;

impl Rule for CascadingDeleteBlastRadiusRule {
    fn id(&self) -> &'static str {
        "cascading-delete-blast-radius"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Delete child rows in bounded batches from leaf tables upward before deleting parent rows."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        DML_TOPOLOGY_CAPABILITIES
    }

    /// Flags `DELETE` statements on a parent table that trigger `ON DELETE CASCADE` deletions across referencing child tables.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        let is_delete = (dml.kind == DmlKind::Delete && !dml.where_is_const_false)
            || dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Delete));
        if !is_delete {
            return Vec::new();
        }

        let mut visited = HashSet::from([dml.target_id.clone()]);
        let mut queue = VecDeque::from([dml.target_id.clone()]);
        let mut raw_cascaded: Vec<(ObjectId, Option<u64>)> = Vec::new();

        while let Some(parent_id) = queue.pop_front() {
            for edge in context.state().local.graph.edges() {
                if edge.referenced != parent_id {
                    continue;
                }
                let DependencyKind::ForeignKey {
                    constraint_name: Some(cname),
                    ..
                } = &edge.kind
                else {
                    continue;
                };
                let child_id = &edge.dependent;
                let Some(child_rel) = context.pre_state().relations.get(child_id) else {
                    continue;
                };
                if !child_rel.on_delete_cascade_fks.contains(cname) {
                    continue;
                }
                if visited.insert(child_id.clone()) {
                    raw_cascaded.push((child_id.clone(), child_rel.estimated_rows));
                    queue.push_back(child_id.clone());
                }
            }
        }

        if raw_cascaded.is_empty() {
            return Vec::new();
        }

        // Avoid double-counting a partitioned parent and its leaf partitions when both
        // are reached via cloned partition FKs. If a parent's leaf partitions are in the
        // cascade set and carry non-zero estimates, drop the parent's redundant aggregate
        // or zero placeholder when summing.
        let cascaded_set: HashSet<ObjectId> =
            raw_cascaded.iter().map(|(id, _)| id.clone()).collect();
        let mut cascaded_children: Vec<(ObjectId, Option<u64>)> = Vec::new();
        let mut total_cascaded_rows: u64 = 0;
        let mut any_unknown_rows = false;

        for (id, est) in &raw_cascaded {
            let descendants = context.state().local.graph.partition_descendants(id);
            let has_counted_descendant = descendants.iter().any(|d| {
                cascaded_set.contains(d)
                    && context
                        .pre_state()
                        .relations
                        .get(d)
                        .and_then(|r| r.estimated_rows)
                        .is_some_and(|rows| rows > 0)
            });
            if has_counted_descendant {
                continue;
            }
            match est {
                Some(rows) => {
                    total_cascaded_rows = total_cascaded_rows.saturating_add(*rows);
                }
                None => {
                    any_unknown_rows = true;
                }
            }
            cascaded_children.push((id.clone(), *est));
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        if !any_unknown_rows && total_cascaded_rows < tier2 {
            return Vec::new();
        }

        let tier = if total_cascaded_rows >= tier1 {
            ViolationTier::Tier1
        } else {
            ViolationTier::Tier2
        };
        let chain_desc = cascaded_children
            .iter()
            .map(|(id, r)| match r {
                Some(rows) => format!("{id} (~{rows} rows)"),
                None => format!("{id} (unknown row count)"),
            })
            .collect::<Vec<_>>()
            .join(" -> ");

        let cumulative_desc = if any_unknown_rows {
            format!("~{total_cascaded_rows}+ cumulative child rows (incomplete statistics)")
        } else {
            format!("~{total_cascaded_rows} cumulative child rows")
        };

        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier,
            reason: format!(
                "DELETE on \"{}\" cascades via ON DELETE CASCADE to {} ({cumulative_desc})",
                dml.target_id, chain_desc
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

pub(crate) struct DmlAfterAccessExclusiveLockRule;

impl DmlAfterAccessExclusiveLockRule {
    pub(crate) fn transaction_has_prior_activity_on(
        state: &crate::_internal::analysis::state::AnalysisState,
        table_id: &ObjectId,
        expected_is_dml: bool,
    ) -> bool {
        let mut matching_ids = HashSet::from([table_id.clone()]);
        for frame in state.local.transactions.iter().rev() {
            for change in frame.undo_log.iter().rev() {
                match change {
                    StateChange::RelationRename { old_id, new_id, .. } => {
                        if matching_ids.remove(new_id) {
                            matching_ids.insert(old_id.clone());
                        }
                    }
                    StateChange::TransactionTableActivity { id, is_dml }
                        if *is_dml == expected_is_dml && matching_ids.contains(id) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
        }
        false
    }
}

impl Rule for DmlAfterAccessExclusiveLockRule {
    fn id(&self) -> &'static str {
        "dml-after-access-exclusive-lock"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Split schema DDL and bulk data backfills into separate transactions so AccessExclusiveLock is not held across data modifications."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        DML_TRANSACTION_CAPABILITIES
    }

    /// Flags DML statements executed inside a transaction block after an earlier statement in the same
    /// transaction acquired an `ACCESS EXCLUSIVE` lock on a pre-existing table, prolonging the lock window.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let is_compound_validate = matches!(
            context.mutation(),
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::ValidateConstraint { .. }
                ) && context
                    .state()
                    .local
                    .compound_alter_access_exclusive_targets
                    .contains(&alter.id)
        );
        if !context.state().in_transaction() && !is_compound_validate {
            return Vec::new();
        }

        let mut is_validate_after_strong_lock = false;
        let (targets, current_is_dml): (Vec<ObjectId>, bool) = match context.mutation() {
            Mutation::Dml(dml) => (vec![dml.target_id.clone()], true),
            Mutation::AlterTable(alter) => {
                if matches!(
                    alter.action,
                    AlterTableActionMutation::ValidateConstraint { .. }
                ) {
                    if is_compound_validate
                        || Self::transaction_has_prior_activity_on(
                            context.state(),
                            &alter.id,
                            false,
                        )
                    {
                        is_validate_after_strong_lock = true;
                        (vec![alter.id.clone()], false)
                    } else {
                        (Vec::new(), false)
                    }
                } else if crate::_internal::analysis::state::AnalysisState::alter_table_action_takes_strong_lock(
                    &alter.action,
                ) {
                    (vec![alter.id.clone()], false)
                } else {
                    (Vec::new(), false)
                }
            }
            Mutation::CreateIndex(ci) if !ci.concurrently => (vec![ci.table.clone()], false),
            Mutation::DropIndex(di) if !di.concurrently => {
                let ids = di
                    .ids
                    .iter()
                    .filter_map(|idx_id| {
                        context.pre_state().indexes.iter().find_map(|edge| {
                            (edge.dependent == *idx_id).then(|| edge.referenced.clone())
                        })
                    })
                    .collect();
                (ids, false)
            }
            Mutation::CreateTrigger(t) => (vec![t.table.clone()], false),
            Mutation::DropTrigger(t) => (vec![t.table.clone()], false),
            Mutation::RenameTrigger(t) => (vec![t.table.clone()], false),
            Mutation::CreatePolicy(p) => (vec![p.table.clone()], false),
            Mutation::AlterPolicy(p) => (vec![p.table.clone()], false),
            Mutation::DropPolicy(p) => (vec![p.table.clone()], false),
            Mutation::CreateRule(r) => (vec![r.table.clone()], false),
            Mutation::AlterRule(r) => (vec![r.table.clone()], false),
            Mutation::DropRule(r) => (vec![r.table.clone()], false),
            Mutation::Truncate(tr) => (tr.targets.iter().map(|t| t.id.clone()).collect(), false),
            Mutation::Rename(r) => (vec![r.old_id.clone(), r.new_id.clone()], false),
            Mutation::LockTable(lt) if lt.mode.blocks_writes() => {
                let mut ids = Vec::new();
                for target in &lt.targets {
                    ids.push(target.id.clone());
                    if !target.only {
                        ids.extend(context.state().inherited_descendants(&target.id));
                        ids.extend(
                            context
                                .state()
                                .local
                                .graph
                                .partition_descendants(&target.id),
                        );
                    }
                }
                (ids, false)
            }
            Mutation::Cluster(crate::_internal::analysis::mutations::ClusterMutation {
                table: Some(id),
                ..
            }) => {
                let mut ids = vec![id.clone()];
                ids.extend(context.state().local.graph.partition_descendants(id));
                (ids, false)
            }
            _ => (Vec::new(), false),
        };
        if targets.is_empty() {
            return Vec::new();
        }

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let mut seen_tables = HashSet::new();
        let mut violations = Vec::new();

        for table_id in &targets {
            if !seen_tables.insert(table_id.clone()) {
                continue;
            }
            let Some(rel) = context.pre_state().relations.get(table_id) else {
                continue;
            };
            if rel.generation > 0 || rel.persistence == Persistence::Temporary {
                continue;
            }
            let Some(rows) = rel.estimated_rows else {
                continue;
            };
            if rows < tier2 {
                continue;
            }
            if !is_validate_after_strong_lock
                && !Self::transaction_has_prior_activity_on(
                    context.state(),
                    table_id,
                    !current_is_dml,
                )
            {
                continue;
            }
            let tier = if rows >= tier1 {
                ViolationTier::Tier1
            } else {
                ViolationTier::Tier2
            };
            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: table_id.to_string(),
                tier,
                reason: format!(
                    "Combining strong-lock DDL and DML on table \"{table_id}\" (~{rows} rows) in the same transaction holds table locks across the entire data modification"
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            });
        }

        violations
    }
}

pub(crate) struct SleepWhileHoldingLockRule;

impl Rule for SleepWhileHoldingLockRule {
    fn id(&self) -> &'static str {
        "sleep-while-holding-lock"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }

    fn recipe(&self) -> &'static str {
        "Never call pg_sleep() inside a transaction that holds table or row locks; commit the transaction before sleeping or move delays outside SQL transactions."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        &[RuleCapability::TransactionState]
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::Sleep { function } = context.mutation() else {
            return Vec::new();
        };
        if !context.state().in_transaction() {
            return Vec::new();
        }
        let mut locked_tables: Vec<ObjectId> = Vec::new();
        let mut dml_tables: Vec<ObjectId> = Vec::new();
        for frame in &context.state().local.transactions {
            for change in &frame.undo_log {
                if let StateChange::TransactionTableActivity { id, is_dml } = change {
                    let is_temp = matches!(
                        context.state().get_relation(id),
                        Some(crate::_internal::model::relation::RelationOverlay::Present(r))
                            if r.persistence == Persistence::Temporary
                    );
                    if is_temp {
                        continue;
                    }
                    if *is_dml {
                        if !dml_tables.contains(id) {
                            dml_tables.push(id.clone());
                        }
                    } else if !locked_tables.contains(id) {
                        locked_tables.push(id.clone());
                    }
                }
            }
        }
        if !locked_tables.is_empty() {
            let names = locked_tables
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: locked_tables[0].to_string(),
                tier: ViolationTier::Tier1,
                reason: format!(
                    "Calling {function}() inside a transaction while holding a lock on {names} stalls all queued queries for the entire sleep duration, even on small tables"
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        if !dml_tables.is_empty() {
            let names = dml_tables
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: dml_tables[0].to_string(),
                tier: ViolationTier::Tier2,
                reason: format!(
                    "Calling {function}() inside a transaction while holding row locks on {names} prolongs lock contention"
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        Vec::new()
    }
}
