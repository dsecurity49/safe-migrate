//! Partitioning rules (`partition-lock` and `partition-strategy-mismatch`).
//!
//! Flags `ATTACH PARTITION` without a pre-validated matching `CHECK` constraint, non-concurrent
//! `DETACH PARTITION`, and partition bound/strategy mismatches.

use crate::_internal::analysis::mutations::{AlterTableActionMutation, Mutation};

use crate::_internal::model::relation::Persistence;
use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{BASELINE_STATS_CAPABILITIES, Rule, RuleCapability, RuleContext};

pub(crate) struct PartitionLockRule;

impl Rule for PartitionLockRule {
    fn id(&self) -> &'static str {
        "blocking-partition-mutation"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Attaching a partition scans the partition and detaching can lock the parent. Use DETACH PARTITION CONCURRENTLY where supported and manage locks during low traffic."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        BASELINE_STATS_CAPABILITIES
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        matches!(
            transition.mutation(),
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::AttachPartition { .. }
                        | AlterTableActionMutation::DetachPartition {
                            mode: crate::_internal::analysis::facts::DetachPartitionMode::Immediate,
                            ..
                        }
                        | AlterTableActionMutation::MergePartitions { .. }
                        | AlterTableActionMutation::SplitPartition { .. }
                )
        )
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::CreateTable(create) if create.partition_of.is_some())
            || matches!(
                mutation,
                Mutation::AlterTable(alter)
                    if matches!(
                        alter.action,
                        AlterTableActionMutation::AttachPartition { .. }
                            | AlterTableActionMutation::DetachPartition {
                                mode: crate::_internal::analysis::facts::DetachPartitionMode::Immediate
                                    | crate::_internal::analysis::facts::DetachPartitionMode::Concurrently,
                                ..
                            }
                            | AlterTableActionMutation::MergePartitions { .. }
                            | AlterTableActionMutation::SplitPartition { .. }
                    )
            )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if let Mutation::CreateTable(create) = context.mutation() {
            if let Some(parent) = &create.partition_of {
                return self.evaluate_create_partition(context, parent, &create.id);
            }
            return Vec::new();
        }
        let Mutation::AlterTable(alter) = context.mutation() else {
            return Vec::new();
        };
        match &alter.action {
            AlterTableActionMutation::AttachPartition { child, .. } => {
                self.evaluate_attach(context, alter, child)
            }
            AlterTableActionMutation::DetachPartition { child, mode } => {
                if *mode == crate::_internal::analysis::facts::DetachPartitionMode::Concurrently {
                    // PostgreSQL rejects DETACH PARTITION ... CONCURRENTLY whenever any DEFAULT
                    // partition exists on the parent, including when detaching the DEFAULT itself.
                    let has_default = !context.state().default_partitions_of(&alter.id).is_empty();
                    if has_default {
                        vec![Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.to_string(),
                            tier: ViolationTier::Tier1,
                            reason: format!(
                                "DETACH PARTITION {} CONCURRENTLY on {} fails in PostgreSQL while a DEFAULT partition exists",
                                child, alter.id
                            ),
                            recipe: "Drop or detach the DEFAULT partition first, or use immediate DETACH PARTITION (with a lock_timeout).",
                            dedup_key: None,
                            sql: None,
                        }]
                    } else {
                        Vec::new()
                    }
                } else if *mode == crate::_internal::analysis::facts::DetachPartitionMode::Finalize
                {
                    Vec::new()
                } else {
                    self.evaluate_detach(context, alter)
                }
            }
            AlterTableActionMutation::MergePartitions { sources, .. } => {
                self.evaluate_reshape(context, alter, sources, true)
            }
            AlterTableActionMutation::SplitPartition { source, .. } => {
                self.evaluate_reshape(context, alter, std::slice::from_ref(source), false)
            }
            _ => Vec::new(),
        }
    }
}

impl PartitionLockRule {
    fn evaluate_reshape(
        &self,
        context: &RuleContext<'_>,
        alter: &crate::_internal::analysis::mutations::AlterTable,
        sources: &[crate::_internal::ast::identifiers::ObjectId],
        is_merge: bool,
    ) -> Vec<Violation> {
        let parent = &alter.id;
        let baseline_available = context.state().baseline_is_available();
        let Some(parent_state) = context.pre_state().relations.get(parent) else {
            if crate::_internal::analysis::namespace::is_session_temp_schema(&parent.schema) {
                return Vec::new();
            }
            let tier = self.tier_for(context, context.config().default_rows, false);
            if tier == ViolationTier::Tier3 {
                return Vec::new();
            }
            let op = if is_merge {
                "Merging partitions"
            } else {
                "Splitting a partition"
            };
            let mut reason = format!(
                "{op} on parent table {parent} acquires ACCESS EXCLUSIVE lock while copying rows"
            );
            if !baseline_available {
                reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
            }
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: parent.to_string(),
                tier,
                reason,
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        };
        if parent_state.persistence == Persistence::Temporary
            || parent_state.created_at_tx_depth > 0
        {
            return Vec::new();
        }
        let mut total_rows: u64 = 0;
        let mut used_default = false;
        for src in sources {
            match context
                .pre_state()
                .relations
                .get(src)
                .and_then(|r| r.estimated_rows)
            {
                Some(rows) => total_rows = total_rows.saturating_add(rows),
                None => {
                    used_default = true;
                    total_rows = total_rows.saturating_add(context.config().default_rows);
                }
            }
        }
        let tier = self.tier_for(context, total_rows, false);
        if tier == ViolationTier::Tier3 {
            return Vec::new();
        }
        let op = if is_merge {
            "Merging partitions"
        } else {
            "Splitting a partition"
        };
        let reason = if used_default {
            format!(
                "{op} on parent table {parent} acquires ACCESS EXCLUSIVE lock while copying rows{}",
                crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
            )
        } else {
            format!(
                "{op} on parent table {parent} acquires ACCESS EXCLUSIVE lock while copying ~{total_rows} rows"
            )
        };
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: parent.to_string(),
            tier,
            reason,
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
    /// Flags `CREATE TABLE child PARTITION OF parent` when `parent` has a `DEFAULT` partition,
    /// since PostgreSQL acquires `ACCESS EXCLUSIVE` on both parent and default partition and scans
    /// the default partition.
    fn evaluate_create_partition(
        &self,
        context: &RuleContext<'_>,
        parent: &crate::_internal::ast::identifiers::ObjectId,
        child: &crate::_internal::ast::identifiers::ObjectId,
    ) -> Vec<Violation> {
        let (is_temp, is_hash_partitioned) = match context.pre_state().relations.get(parent) {
            Some(relation) => (
                relation.persistence == Persistence::Temporary,
                relation
                    .partition_type
                    .as_ref()
                    .is_some_and(|kind| kind.to_uppercase().contains("HASH")),
            ),
            None => (
                crate::_internal::analysis::namespace::is_session_temp_schema(&parent.schema),
                false,
            ),
        };
        if is_temp {
            return Vec::new();
        }
        let mut total = 0u64;
        let mut sources = Vec::new();
        let mut stale_leaves = Vec::new();
        let mut used_default_estimate = false;
        for default in context.state().default_partitions_of(parent) {
            if &default == child {
                continue;
            }
            if accumulate_scan_rows(
                context,
                &default,
                &mut total,
                &mut stale_leaves,
                &mut used_default_estimate,
            ) {
                sources.push(format!("default partition {default}"));
            }
        }
        if sources.is_empty() {
            return Vec::new();
        }
        let mut violations = Vec::new();
        let mut tier = self.tier_for(context, total, is_hash_partitioned);
        if total > 0 && tier == ViolationTier::Tier3 {
            tier = ViolationTier::Tier2;
        } else if tier == ViolationTier::Tier3 {
            return violations;
        }
        let reason = if used_default_estimate || !context.state().baseline_is_available() {
            format!(
                "Creating partition {} of {} takes ACCESS EXCLUSIVE on parent and {} and scans the default partition{}",
                child,
                parent,
                sources.join(" and "),
                crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX,
            )
        } else {
            format!(
                "Creating partition {} of {} takes ACCESS EXCLUSIVE on parent and {} and scans {} rows",
                child,
                parent,
                sources.join(" and "),
                total
            )
        };
        violations.push(Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: parent.to_string(),
            tier,
            reason,
            recipe: "Avoid creating new partitions while a populated DEFAULT partition exists; detach or drain the DEFAULT partition during a low-traffic window with a bounded lock_timeout.",
            dedup_key: None,
            sql: None,
        });
        violations
    }

    /// Size an attach by the new partition plus every default partition it
    /// must scan; HASH parents use half the normal thresholds.
    fn evaluate_attach(
        &self,
        context: &RuleContext<'_>,
        alter: &crate::_internal::analysis::mutations::AlterTable,
        child: &crate::_internal::ast::identifiers::ObjectId,
    ) -> Vec<Violation> {
        let parent = &alter.id;
        let (is_temp, is_hash_partitioned) = match context.pre_state().relations.get(parent) {
            Some(relation) => (
                relation.persistence == Persistence::Temporary,
                relation
                    .partition_type
                    .as_ref()
                    .is_some_and(|kind| kind.to_uppercase().contains("HASH")),
            ),
            None => (
                crate::_internal::analysis::namespace::is_session_temp_schema(&parent.schema),
                false,
            ),
        };
        if is_temp {
            return Vec::new();
        }

        let mut child_total = 0u64;
        let mut default_total = 0u64;
        let mut sources = Vec::new();
        let mut stale_leaves = Vec::new();
        let mut used_default_estimate = false;
        let child_lacks_check =
            !Self::child_has_validated_partition_bound_check(context, parent, child);
        if child_lacks_check
            && accumulate_scan_rows(
                context,
                child,
                &mut child_total,
                &mut stale_leaves,
                &mut used_default_estimate,
            )
        {
            sources.push(format!("partition {child}"));
        }
        for default in context.state().default_partitions_of(parent) {
            if &default == child {
                continue;
            }
            if accumulate_scan_rows(
                context,
                &default,
                &mut default_total,
                &mut stale_leaves,
                &mut used_default_estimate,
            ) {
                sources.push(format!("default partition {default}"));
            }
        }
        let total = child_total.saturating_add(default_total);
        if sources.is_empty() {
            return Vec::new();
        }

        let mut violations = Vec::new();
        if !stale_leaves.is_empty() {
            violations.push(self.stale_violation(
                parent,
                format!(
                    "Statistics for {} are stale or missing. Lock evaluations may be inaccurate.",
                    join_names(&stale_leaves)
                ),
            ));
        }

        let mut tier = self.tier_for(context, total, is_hash_partitioned);
        let child_is_brand_new_empty = context
            .pre_state()
            .relations
            .get(child)
            .is_some_and(|r| r.generation > 0 && r.estimated_rows == Some(0));
        let promotes_child = child_lacks_check && !child_is_brand_new_empty && child_total > 0;
        let promotes_default = default_total > 0;
        if (promotes_child || promotes_default) && tier == ViolationTier::Tier3 {
            tier = ViolationTier::Tier2;
        }
        if tier == ViolationTier::Tier3 {
            return violations;
        }

        let unknown_row_count = used_default_estimate
            || (!context.state().baseline_is_available()
                && !context.pre_state().relations.contains_key(child));
        let mut reason = if unknown_row_count {
            format!(
                "Attaching {} to {} scans the partition",
                sources.join(" and "),
                parent
            )
        } else {
            format!(
                "Attaching {} to {} scans {} rows",
                sources.join(" and "),
                parent,
                total
            )
        };
        if is_hash_partitioned {
            reason.push_str(" [HASH partitioning escalates lock severity]");
        }
        if unknown_row_count {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        } else if !stale_leaves.is_empty() {
            reason.push_str(" [WARNING: Based on offline/stale statistics]");
        }
        violations.push(Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: parent.to_string(),
            tier,
            reason,
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        });
        violations
    }

    /// Returns `true` when `child` already carries a validated `CHECK` constraint whose `AND`
    /// conjuncts cover every predicate synthesized from the `ATTACH PARTITION` bound.
    fn child_has_validated_partition_bound_check(
        context: &RuleContext<'_>,
        parent: &crate::_internal::ast::identifiers::ObjectId,
        child: &crate::_internal::ast::identifiers::ObjectId,
    ) -> bool {
        let crate::_internal::analysis::mutations::Mutation::AlterTable(alter) = context.mutation()
        else {
            return false;
        };
        let crate::_internal::analysis::mutations::AlterTableActionMutation::AttachPartition {
            strategy,
            bound,
            ..
        } = &alter.action
        else {
            return false;
        };
        let Some(parent_rel) = context.pre_state().relations.get(parent) else {
            return false;
        };
        let Some(child_rel) = context.pre_state().relations.get(child) else {
            return false;
        };
        let (Some(strategy), Some(bound)) = (
            strategy.as_deref().or(parent_rel.partition_type.as_deref()),
            bound.as_deref(),
        ) else {
            return false;
        };
        let Some(keys) = context.state().partition_key_columns(parent) else {
            return false;
        };
        let Some(raw_clauses) = context
            .state()
            .synthesize_partition_check_clauses_for_implication(strategy, bound, &keys, child_rel)
        else {
            return false;
        };
        let required_clauses: Vec<crate::_internal::analysis::expr_ir::ExprIr> = raw_clauses
            .iter()
            .filter_map(|sql| {
                crate::_internal::analysis::expr_visitor::ExprVisitor::parse_expression(sql)
            })
            .collect();
        if required_clauses.is_empty() || required_clauses.len() != raw_clauses.len() {
            return false;
        }
        let mut proven_conjuncts = Vec::new();
        for ((rel_id, _), constraint) in &context.pre_state().constraints {
            if rel_id != child
                || constraint.kind != crate::_internal::model::constraint::ConstraintKind::Check
                || !constraint.validated
            {
                continue;
            }
            if let Some(def) = &constraint.definition
                && let Some(ir) =
                    crate::_internal::analysis::expr_visitor::ExprVisitor::parse_expression_preserving_partials(def)
            {
                let ir = ir.normalize_target_qualifier(&child_rel.id.name);
                if !ir.contains_opaque() {
                    Self::collect_normalized_conjuncts(&ir, &mut proven_conjuncts);
                }
            }
        }
        required_clauses.iter().all(|req| {
            Self::column_not_null_implies(child_rel, req)
                || proven_conjuncts
                    .iter()
                    .any(|prov| Self::expr_ir_implies_bound(context.state(), child_rel, prov, req))
        })
    }

    fn collect_normalized_conjuncts(
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
        out: &mut Vec<crate::_internal::analysis::expr_ir::ExprIr>,
    ) {
        use crate::_internal::analysis::expr_ir::ExprIr;
        let normalized = Self::strip_expr_ir_casts(expr);
        if let ExprIr::BinaryOp { left, op, right } = &normalized
            && op.eq_ignore_ascii_case("AND")
        {
            Self::collect_normalized_conjuncts(left, out);
            Self::collect_normalized_conjuncts(right, out);
        } else {
            out.push(normalized);
        }
    }

    fn strip_expr_ir_casts(
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> crate::_internal::analysis::expr_ir::ExprIr {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match expr {
            ExprIr::Cast { expr: inner, .. } => Self::strip_expr_ir_casts(inner),
            ExprIr::UnaryOp { op, expr: inner } => ExprIr::UnaryOp {
                op: op.to_ascii_uppercase(),
                expr: Box::new(Self::strip_expr_ir_casts(inner)),
            },
            ExprIr::BinaryOp { left, op, right } => ExprIr::BinaryOp {
                left: Box::new(Self::strip_expr_ir_casts(left)),
                op: op.to_ascii_uppercase(),
                right: Box::new(Self::strip_expr_ir_casts(right)),
            },
            ExprIr::FunctionCall { name, args } => ExprIr::FunctionCall {
                name: name.to_ascii_lowercase(),
                args: args.iter().map(Self::strip_expr_ir_casts).collect(),
            },
            other => other.clone(),
        }
    }

    fn extract_not_null_target(
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<&crate::_internal::analysis::expr_ir::ExprIr> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        match expr {
            ExprIr::FunctionCall { name, args } if name == "<notnull>" && args.len() == 1 => {
                Some(&args[0])
            }
            ExprIr::UnaryOp { op, expr } if op.eq_ignore_ascii_case("IS NOT NULL") => {
                Some(expr.as_ref())
            }
            ExprIr::BinaryOp { left, op, right }
                if op.eq_ignore_ascii_case("IS NOT")
                    && matches!(
                        right.as_ref(),
                        ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("NULL")
                    ) =>
            {
                Some(left.as_ref())
            }
            _ => None,
        }
    }

    fn column_not_null_implies(
        child_rel: &crate::_internal::model::relation::RelationState,
        required: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> bool {
        let req_norm = Self::strip_expr_ir_casts(required);
        if let Some(crate::_internal::analysis::expr_ir::ExprIr::ColumnRef(col)) =
            Self::extract_not_null_target(&req_norm)
        {
            let tail = col.rsplit('.').next().unwrap_or(col);
            return child_rel.get_column(tail).is_some_and(|c| !c.is_nullable);
        }
        false
    }

    fn extract_comparison_parts(
        expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> Option<(
        &crate::_internal::analysis::expr_ir::ExprIr,
        &'static str,
        &str,
    )> {
        use crate::_internal::analysis::expr_ir::ExprIr;
        let ExprIr::BinaryOp { left, op, right } = expr else {
            return None;
        };
        if let ExprIr::Literal(lit) = right.as_ref() {
            let norm = match op.as_str() {
                "=" => "=",
                "<" => "<",
                "<=" => "<=",
                ">" => ">",
                ">=" => ">=",
                _ => return None,
            };
            return Some((left.as_ref(), norm, lit.as_str()));
        }
        if let ExprIr::Literal(lit) = left.as_ref() {
            let flipped = match op.as_str() {
                "=" => "=",
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                _ => return None,
            };
            return Some((right.as_ref(), flipped, lit.as_str()));
        }
        None
    }

    /// Exact arbitrary-precision decimal comparison (no floating-point rounding).
    /// Returns `None` for non-decimal literals (e.g. scientific notation, NaN, Infinity).
    fn compare_exact_decimal(a: &str, b: &str) -> Option<std::cmp::Ordering> {
        fn parse_parts(raw: &str) -> Option<(bool, &str, &str)> {
            let s = raw.trim();
            let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
                (true, r)
            } else if let Some(r) = s.strip_prefix('+') {
                (false, r)
            } else {
                (false, s)
            };
            let (int_raw, frac_raw) = match rest.split_once('.') {
                Some((i, f)) => (i, f),
                None => (rest, ""),
            };
            if (int_raw.is_empty() && frac_raw.is_empty())
                || !int_raw.bytes().all(|c| c.is_ascii_digit())
                || !frac_raw.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let int_norm = int_raw.trim_start_matches('0');
            let frac_norm = frac_raw.trim_end_matches('0');
            let is_zero = int_norm.is_empty() && frac_norm.is_empty();
            Some((neg && !is_zero, int_norm, frac_norm))
        }
        let (a_neg, a_int, a_frac) = parse_parts(a)?;
        let (b_neg, b_int, b_frac) = parse_parts(b)?;
        match (a_neg, b_neg) {
            (true, false) => Some(std::cmp::Ordering::Less),
            (false, true) => Some(std::cmp::Ordering::Greater),
            (neg, _) => {
                let mag = a_int
                    .len()
                    .cmp(&b_int.len())
                    .then_with(|| a_int.cmp(b_int))
                    .then_with(|| a_frac.cmp(b_frac));
                Some(if neg { mag.reverse() } else { mag })
            }
        }
    }

    fn expr_ir_implies_bound(
        state: &crate::_internal::analysis::state::AnalysisState,
        child_rel: &crate::_internal::model::relation::RelationState,
        proven: &crate::_internal::analysis::expr_ir::ExprIr,
        required: &crate::_internal::analysis::expr_ir::ExprIr,
    ) -> bool {
        let req_norm = Self::strip_expr_ir_casts(required);
        if *proven == req_norm {
            return true;
        }
        // Note: SQL CHECK constraints treat UNKNOWN (NULL comparisons like `k >= 0`) as
        // satisfied, so only an explicit `IS NOT NULL` proves non-nullability.
        if let (Some((p_lhs, p_op, p_lit)), Some((r_lhs, r_op, r_lit))) = (
            Self::extract_comparison_parts(proven),
            Self::extract_comparison_parts(&req_norm),
        ) && p_lhs == r_lhs
        {
            // Determine the partition key's SQL type before applying temporal ordering so
            // text columns are never compared as timestamps and timestamptz vs naive
            // timestamp semantics are respected.
            let col_type_low =
                if let crate::_internal::analysis::expr_ir::ExprIr::ColumnRef(col) = p_lhs {
                    let bare_col = col.rsplit('.').next().unwrap_or(col);
                    child_rel
                        .get_column(bare_col)
                        .and_then(|c| c.data_type.as_deref())
                        .map(|dt| dt.trim().to_ascii_lowercase())
                } else {
                    None
                };
            let is_timestamptz = col_type_low.as_deref().is_some_and(|dt| {
                dt.contains("timestamp with time zone") || dt.contains("timestamptz")
            });
            let is_naive_temporal = !is_timestamptz
                && col_type_low.as_deref().is_some_and(|dt| {
                    dt == "date"
                        || dt.starts_with("timestamp")
                        || dt.contains("timestamp without time zone")
                });
            let ord = if is_timestamptz {
                let require_tz = !state.effective_timezone_is_utc();
                match (
                    crate::_internal::rules::temporal::parse_pg_temporal_utc_micros(
                        p_lit, require_tz,
                    ),
                    crate::_internal::rules::temporal::parse_pg_temporal_utc_micros(
                        r_lit, require_tz,
                    ),
                ) {
                    (Some(pt), Some(rt)) => Some(pt.cmp(&rt)),
                    _ => None,
                }
            } else if is_naive_temporal {
                match (
                    crate::_internal::rules::temporal::parse_pg_naive_timestamp_micros(p_lit),
                    crate::_internal::rules::temporal::parse_pg_naive_timestamp_micros(r_lit),
                ) {
                    (Some(pt), Some(rt)) => Some(pt.cmp(&rt)),
                    _ => None,
                }
            } else if col_type_low.as_deref().is_some_and(|dt| {
                matches!(
                    dt.split('(').next().unwrap_or(dt).trim(),
                    "smallint"
                        | "int2"
                        | "integer"
                        | "int"
                        | "int4"
                        | "bigint"
                        | "int8"
                        | "numeric"
                        | "decimal"
                )
            }) {
                let p_clean = p_lit.trim().trim_matches('\'');
                let r_clean = r_lit.trim().trim_matches('\'');
                Self::compare_exact_decimal(p_clean, r_clean)
            } else {
                None
            };
            if let Some(ord) = ord {
                use std::cmp::Ordering;
                return match (p_op, r_op) {
                    (">=", ">=") => ord != Ordering::Less,
                    (">", ">=") | (">", ">") => ord != Ordering::Less,
                    (">=", ">") => ord == Ordering::Greater,
                    ("<=", "<=") => ord != Ordering::Greater,
                    ("<", "<=") | ("<", "<") => ord != Ordering::Greater,
                    ("<=", "<") => ord == Ordering::Less,
                    ("=", "=") => ord == Ordering::Equal,
                    ("=", ">=") => ord != Ordering::Less,
                    ("=", ">") => ord == Ordering::Greater,
                    ("=", "<=") => ord != Ordering::Greater,
                    ("=", "<") => ord == Ordering::Less,
                    _ => false,
                };
            }
        }
        false
    }

    /// Tiers a partition detach by parent size and hash partitioning;
    /// temporary parents are skipped.
    fn evaluate_detach(
        &self,
        context: &RuleContext<'_>,
        alter: &crate::_internal::analysis::mutations::AlterTable,
    ) -> Vec<Violation> {
        let parent = &alter.id;
        let baseline_available = context.state().baseline_is_available();
        let (is_temp, is_stale, baseline_missing, rows, is_hash_partitioned) =
            match context.pre_state().relations.get(parent) {
                Some(relation) => {
                    let stale =
                        relation.is_stale() && context.state().baseline_relation_is_known(parent);
                    let is_hash = relation
                        .partition_type
                        .as_ref()
                        .is_some_and(|kind| kind.to_uppercase().contains("HASH"));
                    (
                        relation.persistence == Persistence::Temporary,
                        stale,
                        false,
                        relation
                            .estimated_rows
                            .unwrap_or(context.config().default_rows),
                        is_hash,
                    )
                }
                None => (
                    crate::_internal::analysis::namespace::is_session_temp_schema(&parent.schema),
                    context.state().baseline_covers_object(parent),
                    !baseline_available,
                    context.config().default_rows,
                    false,
                ),
            };
        if is_temp {
            return Vec::new();
        }

        let mut violations = Vec::new();
        if is_stale {
            violations.push(self.stale_violation(
                parent,
                format!("Table {parent} statistics are stale. Lock evaluations may be inaccurate."),
            ));
        }

        let tier = self.tier_for(context, rows, is_hash_partitioned);
        if tier == ViolationTier::Tier3 {
            return violations;
        }

        let mut reason = format!("Detaching a partition on heavily utilized parent table {parent}");
        if is_hash_partitioned {
            reason.push_str(" [HASH partitioning escalates lock severity]");
        }
        if is_stale {
            reason.push_str(" [WARNING: Based on offline/stale statistics]");
        } else if baseline_missing {
            reason.push_str(crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX);
        }
        violations.push(Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: parent.to_string(),
            tier,
            reason,
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        });
        violations
    }

    fn stale_violation(
        &self,
        parent: &crate::_internal::ast::identifiers::ObjectId,
        reason: String,
    ) -> Violation {
        Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: parent.to_string(),
            tier: ViolationTier::Tier2,
            reason,
            recipe: "Run ANALYZE to ensure accurate row estimates before structural changes.",
            dedup_key: Some(format!("{}_stale_{}", self.id(), parent)),
            sql: None,
        }
    }

    fn tier_for(
        &self,
        context: &RuleContext<'_>,
        rows: u64,
        is_hash_partitioned: bool,
    ) -> ViolationTier {
        let tier1_threshold = context.config().rule_tier1_threshold(self.id());
        let tier2_threshold = context.config().rule_tier2_threshold(self.id());
        let (tier1_threshold, tier2_threshold) = if is_hash_partitioned {
            (tier1_threshold / 2, tier2_threshold / 2)
        } else {
            (tier1_threshold, tier2_threshold)
        };
        if rows >= tier1_threshold {
            ViolationTier::Tier1
        } else if rows >= tier2_threshold {
            ViolationTier::Tier2
        } else {
            ViolationTier::Tier3
        }
    }
}

/// Accumulate the rows a partition scan touches, using default estimates for
/// leaves absent from the baseline and recording stale or missing statistics.
fn accumulate_scan_rows(
    context: &RuleContext<'_>,
    root: &crate::_internal::ast::identifiers::ObjectId,
    total: &mut u64,
    stale_leaves: &mut Vec<crate::_internal::ast::identifiers::ObjectId>,
    used_default_estimate: &mut bool,
) -> bool {
    let leaves = context.state().partition_scan_relations(root);
    if leaves.is_empty() {
        return false;
    }
    for leaf in leaves {
        match context.pre_state().relations.get(&leaf) {
            Some(relation) => {
                let rows = match relation.estimated_rows {
                    Some(rows) => rows,
                    None => {
                        *used_default_estimate = true;
                        context.config().default_rows
                    }
                };
                *total = total.saturating_add(rows);
                if context.state().baseline_relation_is_known(&leaf)
                    && (relation.is_stale() || relation.estimated_rows.is_none())
                {
                    stale_leaves.push(leaf);
                }
            }
            None => {
                *used_default_estimate = true;
                *total = total.saturating_add(context.config().default_rows);
                if context.state().baseline_covers_object(&leaf) {
                    stale_leaves.push(leaf);
                }
            }
        }
    }
    true
}

fn join_names(ids: &[crate::_internal::ast::identifiers::ObjectId]) -> String {
    const MAX_NAMES: usize = 3;
    let mut names = ids
        .iter()
        .take(MAX_NAMES)
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if ids.len() > MAX_NAMES {
        names.push(format!("and {} more", ids.len() - MAX_NAMES));
    }
    names.join(", ")
}

pub(crate) struct PartitionStrategyMismatchRule;

impl Rule for PartitionStrategyMismatchRule {
    fn id(&self) -> &'static str {
        "partition-strategy-mismatch"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier1
    }
    fn recipe(&self) -> &'static str {
        "Ensure the partition being attached matches the parent table's partition strategy (RANGE/LIST/HASH). Mismatched strategies will cause ATTACH PARTITION to fail."
    }

    fn required_capabilities(&self) -> &'static [RuleCapability] {
        crate::_internal::rules::BASELINE_RELATION_CAPABILITIES
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    AlterTableActionMutation::AttachPartition { .. }
                )
        )
    }

    /// Checks `ATTACH PARTITION` bounds (`IN`, `FROM ... TO`, `WITH (MODULUS ...)`) against the parent
    /// partitioned table's declared partitioning strategy (`LIST`, `RANGE`, `HASH`).
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let mut violations = Vec::new();

        if let Mutation::AlterTable(alter) = context.mutation()
            && let AlterTableActionMutation::AttachPartition {
                child, strategy, ..
            } = &alter.action
        {
            let parent_partition_type = context
                .pre_state()
                .relations
                .get(&alter.id)
                .and_then(|rel| rel.partition_type.clone());

            if let Some(parent_type) = parent_partition_type {
                let normalized = |value: &str| {
                    value
                        .to_uppercase()
                        .split('(')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                };
                let parent_kind = normalized(&parent_type);
                let bound_kind = strategy.as_deref().map(normalized);
                let mismatch_kind =
                    bound_kind.filter(|kind| kind != "DEFAULT" && kind != &parent_kind);

                if let Some(part_type) = mismatch_kind {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: format!("{} -> {}", child, alter.id),
                        tier: self.default_tier(),
                        reason: format!(
                            "ATTACH PARTITION: partition {} is {} but parent {} is {} (mismatch)",
                            child, part_type, alter.id, parent_type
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
