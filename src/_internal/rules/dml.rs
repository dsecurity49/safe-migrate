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

fn canonical_cast_type_name(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("pg_catalog.")
        .to_ascii_lowercase();
    let base = trimmed.split('(').next().unwrap_or(&trimmed).trim();
    match base {
        "int2" | "smallserial" => "smallint".to_string(),
        "int" | "int4" | "serial" => "integer".to_string(),
        "int8" | "bigserial" => "bigint".to_string(),
        "float4" => "real".to_string(),
        "float8" => "double precision".to_string(),
        "decimal" => "numeric".to_string(),
        "bool" => "boolean".to_string(),
        "varchar" | "character varying" | "character" | "char" | "bpchar" => "text".to_string(),
        "timestamptz" => "timestamp with time zone".to_string(),
        "timestamp" => "timestamp without time zone".to_string(),
        other => other.to_string(),
    }
}

fn cast_preserves_comparison(
    col: &crate::_internal::model::column::Column,
    target_type: &str,
) -> bool {
    let Some(col_ty) = col.data_type.as_deref() else {
        return false;
    };
    let from = canonical_cast_type_name(col_ty);
    let to = canonical_cast_type_name(target_type);
    if from == to {
        return true;
    }
    // Widening exact numeric casts preserve equality and ordering.
    matches!(
        (from.as_str(), to.as_str()),
        (
            "smallint",
            "integer" | "bigint" | "numeric" | "real" | "double precision"
        ) | ("integer", "bigint" | "numeric" | "double precision")
            | ("bigint", "numeric")
            | ("real", "double precision")
    )
}

fn extract_column_preserving_casts<'a>(
    expr: &'a ExprIr,
    rel: &'a crate::_internal::model::relation::RelationState,
) -> Option<&'a crate::_internal::model::column::Column> {
    match expr {
        ExprIr::ColumnRef(c) => rel.get_column(column_ref_tail(c)),
        ExprIr::Cast {
            expr: inner,
            target_type,
        } => {
            let col = extract_column_preserving_casts(inner, rel)?;
            cast_preserves_comparison(col, target_type).then_some(col)
        }
        _ => None,
    }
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

fn parse_single_select_expr(raw: &str) -> Option<squawk_syntax::ast::Expr> {
    let parsed = squawk_syntax::SourceFile::parse(&format!("SELECT {raw}"));
    if !parsed.errors().is_empty() {
        return None;
    }
    let mut stmts = parsed.tree().stmts();
    let squawk_syntax::ast::Stmt::Select(sel) = stmts.next()? else {
        return None;
    };
    if stmts.next().is_some() {
        return None;
    }
    let mut targets = sel.select_clause()?.target_list()?.targets();
    let target = targets.next()?;
    if targets.next().is_some() {
        return None;
    }
    target.expr()
}

fn decode_sql_string_literal(lit: &str) -> Option<String> {
    let lit_node = parse_single_select_expr(lit)?.unparen().as_literal()?;
    if !lit_node.is_string() {
        return None;
    }
    lit_node.string_value()
}

fn unquote_sql_literal(lit: &str) -> String {
    let trimmed = lit.trim();
    if let Some(decoded) = decode_sql_string_literal(trimmed) {
        return decoded;
    }
    trimmed.to_string()
}

fn parse_numeric_value(raw: &str) -> Option<f64> {
    let s = unquote_sql_literal(raw);
    let trimmed = s.trim();
    if let Ok(v) = trimmed.parse::<f64>()
        && v.is_finite()
    {
        return Some(v);
    }
    // Handle PG 16+ underscore/radix integer literals (`1_000`, `0x10`, `0o20`, `0b10`).
    let expr = parse_single_select_expr(trimmed)?.unparen();
    match expr {
        squawk_syntax::ast::Expr::Literal(lit) => lit.integer_value_u64().map(|v| v as f64),
        squawk_syntax::ast::Expr::PrefixExpr(pe) => {
            let mag = pe.expr()?.unparen().as_literal()?.integer_value_u64()? as f64;
            match pe.op()? {
                squawk_syntax::ast::PrefixOp::Minus(_) => Some(-mag),
                squawk_syntax::ast::PrefixOp::Plus(_) => Some(mag),
                _ => None,
            }
        }
        _ => None,
    }
}

fn extract_literal_text(expr: &ExprIr) -> Option<String> {
    match strip_ir_casts(expr) {
        ExprIr::Literal(lit) => Some(unquote_sql_literal(lit)),
        ExprIr::UnaryOp { op, expr } if op.trim() == "-" => {
            if let ExprIr::Literal(lit) = strip_ir_casts(expr) {
                Some(format!("-{}", unquote_sql_literal(lit)))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn column_is_numeric_type(col: &crate::_internal::model::column::Column) -> bool {
    let Some(ty) = col.data_type.as_deref() else {
        return true;
    };
    let low = ty.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "smallint"
            | "int2"
            | "integer"
            | "int"
            | "int4"
            | "bigint"
            | "int8"
            | "real"
            | "float4"
            | "double precision"
            | "float8"
            | "numeric"
            | "decimal"
            | "smallserial"
            | "serial"
            | "bigserial"
            | "oid"
    ) || low.starts_with("numeric(")
        || low.starts_with("decimal(")
}

fn column_is_boolean_type(col: &crate::_internal::model::column::Column) -> bool {
    col.data_type
        .as_deref()
        .is_some_and(|ty| matches!(ty.trim().to_ascii_lowercase().as_str(), "boolean" | "bool"))
}

fn column_is_temporal_type(col: &crate::_internal::model::column::Column) -> bool {
    let Some(ty) = col.data_type.as_deref() else {
        return false;
    };
    let low = ty.trim().to_ascii_lowercase();
    let base = low.split('(').next().unwrap_or(&low).trim();
    matches!(
        base,
        "date"
            | "timestamp"
            | "timestamptz"
            | "timestamp without time zone"
            | "timestamp with time zone"
    )
}

fn column_is_timestamptz_type(col: &crate::_internal::model::column::Column) -> bool {
    let Some(ty) = col.data_type.as_deref() else {
        return false;
    };
    let low = ty.trim().to_ascii_lowercase();
    let base = low.split('(').next().unwrap_or(&low).trim();
    matches!(base, "timestamptz" | "timestamp with time zone")
}

/// Evaluate a temporal literal or current-time expression (`now()`, `current_timestamp`,
/// `current_date`, and `now() +/- interval '...'`) into UTC microseconds using the
/// deterministic baseline synchronization timestamp.
fn eval_temporal_expr_micros(
    state: &crate::_internal::analysis::state::AnalysisState,
    expr: &ExprIr,
) -> Option<i64> {
    match strip_ir_casts(expr) {
        ExprIr::FunctionCall { name, args } if args.is_empty() => {
            let low = name
                .trim()
                .trim_start_matches("pg_catalog.")
                .to_ascii_lowercase();
            match low.as_str() {
                "now"
                | "current_timestamp"
                | "transaction_timestamp"
                | "statement_timestamp"
                | "clock_timestamp"
                | "localtimestamp" => {
                    let secs = i64::try_from(state.baseline_created_at_unix_secs?).ok()?;
                    secs.checked_mul(1_000_000)
                }
                "current_date" => {
                    let secs = i64::try_from(state.baseline_created_at_unix_secs?).ok()?;
                    let day_secs = secs.div_euclid(86_400) * 86_400;
                    day_secs.checked_mul(1_000_000)
                }
                _ => None,
            }
        }
        ExprIr::BinaryOp { left, op, right } if matches!(op.trim(), "+" | "-") => {
            let base = eval_temporal_expr_micros(state, left)?;
            let delta = extract_literal_text(right)
                .and_then(|s| crate::_internal::rules::temporal::parse_pg_interval_micros(&s))?;
            if op.trim() == "+" {
                base.checked_add(delta)
            } else {
                base.checked_sub(delta)
            }
        }
        _ => None,
    }
}

fn format_synthetic_temporal_micros(micros: i64) -> String {
    format!("__sm_epoch_us:{micros}")
}

fn parse_temporal_stat_micros(raw: &str, is_timestamptz: bool) -> Option<i64> {
    if let Some(rest) = raw.strip_prefix("__sm_epoch_us:") {
        return rest.parse::<i64>().ok();
    }
    if is_timestamptz {
        crate::_internal::rules::temporal::parse_pg_temporal_utc_micros(raw, true)
    } else {
        crate::_internal::rules::temporal::parse_pg_naive_timestamp_micros(raw)
    }
}

fn parse_bool_stat_value(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "t" | "true" | "1" | "yes" | "y" | "on" => Some(true),
        "f" | "false" | "0" | "no" | "n" | "off" => Some(false),
        _ => None,
    }
}

fn column_is_positive_sequence(
    col: &crate::_internal::model::column::Column,
    rel: &crate::_internal::model::relation::RelationState,
) -> bool {
    if !column_is_numeric_type(col) {
        return false;
    }
    if rel.identity_columns.contains_key(&col.name) {
        return true;
    }
    col.default_expr_text.as_deref().is_some_and(|d| {
        let low = d.trim().to_ascii_lowercase();
        low.starts_with("nextval(")
    })
}

/// Estimate the cumulative fraction of histogram-covered rows `<= val` (0.0..=1.0).
fn histogram_cdf(
    state: &crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
    bounds: &[String],
    val: &str,
) -> Option<f64> {
    if bounds.len() < 2 {
        return None;
    }
    let num_buckets = (bounds.len() - 1) as f64;
    if column_is_numeric_type(col)
        && let Some(target_num) = parse_numeric_value(val)
    {
        let parsed: Option<Vec<f64>> = bounds.iter().map(|b| parse_numeric_value(b)).collect();
        if let Some(nums) = parsed {
            if target_num <= nums[0] {
                return Some(0.0);
            }
            if target_num >= *nums.last()? {
                return Some(1.0);
            }
            for i in 0..nums.len() - 1 {
                let lo = nums[i];
                let hi = nums[i + 1];
                if target_num <= hi {
                    let frac = if (hi - lo).abs() < f64::EPSILON {
                        0.5
                    } else {
                        ((target_num - lo) / (hi - lo)).clamp(0.0, 1.0)
                    };
                    return Some(((i as f64) + frac) / num_buckets);
                }
            }
            return Some(1.0);
        }
    }
    if column_is_temporal_type(col) {
        let req_tz = column_is_timestamptz_type(col);
        if let Some(target_us) = parse_temporal_stat_micros(val, req_tz) {
            let parsed: Option<Vec<i64>> = bounds
                .iter()
                .map(|b| parse_temporal_stat_micros(b, req_tz))
                .collect();
            if let Some(ts) = parsed {
                if target_us <= ts[0] {
                    return Some(0.0);
                }
                if target_us >= *ts.last()? {
                    return Some(1.0);
                }
                for i in 0..ts.len() - 1 {
                    let lo = ts[i];
                    let hi = ts[i + 1];
                    if target_us <= hi {
                        let span = (hi - lo) as f64;
                        let frac = if span <= 0.0 {
                            0.5
                        } else {
                            ((target_us - lo) as f64 / span).clamp(0.0, 1.0)
                        };
                        return Some(((i as f64) + frac) / num_buckets);
                    }
                }
                return Some(1.0);
            }
        }
    }
    if compare_stat_value_for_col(state, col, val, &bounds[0])? != std::cmp::Ordering::Greater {
        return Some(0.0);
    }
    if compare_stat_value_for_col(state, col, val, bounds.last()?)? != std::cmp::Ordering::Less {
        return Some(1.0);
    }
    for i in 0..bounds.len() - 1 {
        if compare_stat_value_for_col(state, col, val, &bounds[i + 1])?
            != std::cmp::Ordering::Greater
        {
            return Some(((i as f64) + 0.5) / num_buckets);
        }
    }
    Some(1.0)
}

fn resolve_enum_variants<'a>(
    state: &'a crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
) -> Option<&'a [String]> {
    let mut tid = col.type_id.clone().or_else(|| {
        col.data_type
            .as_deref()
            .and_then(|dt| state.resolve_type_reference(dt))
    })?;
    for _ in 0..8 {
        let ty = match state.local.types.get(&tid) {
            Some(crate::_internal::model::types::TypeOverlay::Present(t)) => Some(t),
            _ => None,
        }?;
        match &ty.kind {
            crate::_internal::model::types::TypeKind::Enum { variants } => {
                return Some(variants.as_slice());
            }
            crate::_internal::model::types::TypeKind::Domain {
                base_type_id,
                base_type,
                ..
            } => {
                tid = base_type_id
                    .clone()
                    .or_else(|| state.resolve_type_reference(base_type))?;
            }
            _ => return None,
        }
    }
    None
}

fn compare_stat_value_for_col(
    state: &crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
    a: &str,
    b: &str,
) -> Option<std::cmp::Ordering> {
    if column_is_boolean_type(col)
        && let (Some(ba), Some(bb)) = (parse_bool_stat_value(a), parse_bool_stat_value(b))
    {
        return Some(ba.cmp(&bb));
    }
    if column_is_numeric_type(col) {
        if let (Ok(ia), Ok(ib)) = (a.trim().parse::<i128>(), b.trim().parse::<i128>()) {
            return Some(ia.cmp(&ib));
        }
        if let (Some(na), Some(nb)) = (parse_numeric_value(a), parse_numeric_value(b)) {
            return Some(na.total_cmp(&nb));
        }
    }
    if column_is_temporal_type(col) {
        let req_tz = column_is_timestamptz_type(col);
        if let (Some(ta), Some(tb)) = (
            parse_temporal_stat_micros(a, req_tz),
            parse_temporal_stat_micros(b, req_tz),
        ) {
            return Some(ta.cmp(&tb));
        }
    }
    if let Some(variants) = resolve_enum_variants(state, col) {
        let pa = variants.iter().position(|v| v == a)?;
        let pb = variants.iter().position(|v| v == b)?;
        return Some(pa.cmp(&pb));
    }
    let resolved_tid = col.type_id.clone().or_else(|| {
        col.data_type
            .as_deref()
            .and_then(|dt| state.resolve_type_reference(dt))
    });
    if resolved_tid
        .as_ref()
        .is_some_and(|id| id.schema != "pg_catalog")
    {
        return None;
    }
    Some(a.cmp(b))
}

#[allow(clippy::too_many_arguments)]
fn estimate_between_selectivity(
    state: &crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
    rel: &crate::_internal::model::relation::RelationState,
    raw_lo: &str,
    raw_hi: &str,
    symmetric: bool,
    lo_inclusive: bool,
    hi_inclusive: bool,
    rows: u64,
) -> Option<f64> {
    let (lo, hi, lo_inc, hi_inc) = if symmetric
        && compare_stat_value_for_col(state, col, raw_lo, raw_hi)? == std::cmp::Ordering::Greater
    {
        (raw_hi, raw_lo, hi_inclusive, lo_inclusive)
    } else {
        (raw_lo, raw_hi, lo_inclusive, hi_inclusive)
    };
    match compare_stat_value_for_col(state, col, lo, hi)? {
        std::cmp::Ordering::Greater => return Some(0.0),
        std::cmp::Ordering::Equal if !lo_inc || !hi_inc => return Some(0.0),
        std::cmp::Ordering::Equal => return estimate_eq_selectivity(state, col, rel, lo, rows),
        std::cmp::Ordering::Less => {}
    }
    let stats = rel.column_stats.get(&col.name)?;
    let null_frac = stats
        .null_frac
        .map(f64::from)
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    let non_null = (1.0_f64 - null_frac).max(0.0);
    let mut mcv_match = 0.0;
    let mut mcv_total = 0.0;
    for (mv, &freq) in stats
        .most_common_vals
        .iter()
        .zip(stats.most_common_freqs.iter())
    {
        let f = f64::from(freq).clamp(0.0, 1.0);
        mcv_total += f;
        let lo_ord = compare_stat_value_for_col(state, col, mv, lo)?;
        let hi_ord = compare_stat_value_for_col(state, col, mv, hi)?;
        let lo_ok = if lo_inc {
            lo_ord != std::cmp::Ordering::Less
        } else {
            lo_ord == std::cmp::Ordering::Greater
        };
        let hi_ok = if hi_inc {
            hi_ord != std::cmp::Ordering::Greater
        } else {
            hi_ord == std::cmp::Ordering::Less
        };
        if lo_ok && hi_ok {
            mcv_match += f;
        }
    }
    if stats.histogram_bounds.len() < 2 {
        if !stats.most_common_vals.is_empty() && mcv_total >= non_null - 0.05 {
            return Some(mcv_match.clamp(0.0, 1.0));
        }
        return None;
    }
    let hist_weight = (non_null - mcv_total).max(0.0);
    let cdf_lo = histogram_cdf(state, col, &stats.histogram_bounds, lo)?;
    let cdf_hi = histogram_cdf(state, col, &stats.histogram_bounds, hi)?;
    let hist_frac = (cdf_hi - cdf_lo).max(0.0).clamp(0.0, 1.0);
    Some((mcv_match + hist_weight * hist_frac).clamp(0.0, 1.0))
}

fn estimate_range_selectivity(
    state: &crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
    rel: &crate::_internal::model::relation::RelationState,
    op: &str,
    val: &str,
) -> Option<f64> {
    let null_frac = rel
        .column_stats
        .get(&col.name)
        .and_then(|s| s.null_frac)
        .map(f64::from)
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    let non_null = (1.0_f64 - null_frac).max(0.0);

    if let Some(stats) = rel.column_stats.get(&col.name) {
        let mut mcv_match = 0.0;
        let mut mcv_total = 0.0;
        for (mv, &freq) in stats
            .most_common_vals
            .iter()
            .zip(stats.most_common_freqs.iter())
        {
            let f = f64::from(freq).clamp(0.0, 1.0);
            mcv_total += f;
            let ord = compare_stat_value_for_col(state, col, mv, val)?;
            let matches = match op {
                ">" => ord == std::cmp::Ordering::Greater,
                ">=" => ord != std::cmp::Ordering::Less,
                "<" => ord == std::cmp::Ordering::Less,
                "<=" => ord != std::cmp::Ordering::Greater,
                _ => false,
            };
            if matches {
                mcv_match += f;
            }
        }
        if stats.histogram_bounds.len() >= 2 {
            let hist_weight = (non_null - mcv_total).max(0.0);
            if let Some(cdf) = histogram_cdf(state, col, &stats.histogram_bounds, val) {
                let hist_frac = match op {
                    ">" | ">=" => (1.0 - cdf).clamp(0.0, 1.0),
                    "<" | "<=" => cdf.clamp(0.0, 1.0),
                    _ => return None,
                };
                return Some((mcv_match + hist_weight * hist_frac).clamp(0.0, 1.0));
            }
        } else if !stats.most_common_vals.is_empty() && mcv_total >= non_null - 0.05 {
            return Some(mcv_match.clamp(0.0, 1.0));
        }
    }

    if column_is_positive_sequence(col, rel)
        && let Some(num) = parse_numeric_value(val)
    {
        match op {
            ">" if num <= 0.0 => return Some(non_null),
            ">=" if num <= 1.0 => return Some(non_null),
            "<" if num <= 1.0 => return Some(0.0),
            "<=" if num <= 0.0 => return Some(0.0),
            _ => {}
        }
    }
    None
}

fn estimate_eq_selectivity(
    state: &crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
    rel: &crate::_internal::model::relation::RelationState,
    val: &str,
    rows: u64,
) -> Option<f64> {
    let stats = rel.column_stats.get(&col.name)?;
    let null_frac = stats
        .null_frac
        .map(f64::from)
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    let mut mcv_total = 0.0;
    for (mv, &freq) in stats
        .most_common_vals
        .iter()
        .zip(stats.most_common_freqs.iter())
    {
        let f = f64::from(freq).clamp(0.0, 1.0);
        mcv_total += f;
        if compare_stat_value_for_col(state, col, mv, val) == Some(std::cmp::Ordering::Equal)
            || mv == val
        {
            return Some(f);
        }
    }
    let nd_raw = stats.n_distinct.map(f64::from)?;
    let nd = if nd_raw < 0.0 {
        (-nd_raw * (rows as f64)).max(1.0)
    } else if nd_raw > 0.0 {
        nd_raw
    } else {
        return None;
    };
    let rem_freq = (1.0 - null_frac - mcv_total).max(0.0);
    let rem_distinct = (nd - stats.most_common_vals.len() as f64).max(1.0);
    Some((rem_freq / rem_distinct).clamp(0.0, 1.0))
}

fn flatten_and_conjuncts<'a>(expr: &'a ExprIr, out: &mut Vec<&'a ExprIr>) {
    match strip_ir_casts(expr) {
        ExprIr::BinaryOp { left, op, right } if op.trim().eq_ignore_ascii_case("AND") => {
            flatten_and_conjuncts(left, out);
            flatten_and_conjuncts(right, out);
        }
        other => out.push(other),
    }
}

fn extract_bound_value(
    state: &crate::_internal::analysis::state::AnalysisState,
    col: &crate::_internal::model::column::Column,
    expr: &ExprIr,
) -> Option<String> {
    if let Some(lit) = extract_literal_text(expr) {
        return Some(lit);
    }
    if column_is_temporal_type(col)
        && let Some(micros) = eval_temporal_expr_micros(state, expr)
    {
        return Some(format_synthetic_temporal_micros(micros));
    }
    None
}

fn extract_range_bound<'a>(
    state: &crate::_internal::analysis::state::AnalysisState,
    expr: &'a ExprIr,
    rel: &'a crate::_internal::model::relation::RelationState,
) -> Option<(
    &'a crate::_internal::model::column::Column,
    &'static str,
    String,
)> {
    let ExprIr::BinaryOp { left, op, right } = strip_ir_casts(expr) else {
        return None;
    };
    let op_up = op.trim().to_ascii_uppercase();
    if !matches!(op_up.as_str(), ">" | ">=" | "<" | "<=") {
        return None;
    }
    if let Some(col) = extract_column_preserving_casts(left, rel)
        && let Some(lit) = extract_bound_value(state, col, right)
    {
        let norm_op = match op_up.as_str() {
            ">" => ">",
            ">=" => ">=",
            "<" => "<",
            "<=" => "<=",
            _ => return None,
        };
        return Some((col, norm_op, lit));
    }
    if let Some(col) = extract_column_preserving_casts(right, rel)
        && let Some(lit) = extract_bound_value(state, col, left)
    {
        let flipped = match op_up.as_str() {
            ">" => "<",
            ">=" => "<=",
            "<" => ">",
            "<=" => ">=",
            _ => return None,
        };
        return Some((col, flipped, lit));
    }
    None
}

fn estimate_null_test_selectivity(
    col: &crate::_internal::model::column::Column,
    rel: &crate::_internal::model::relation::RelationState,
    is_not_null: bool,
) -> Option<f64> {
    let null_frac = if !col.is_nullable {
        Some(0.0)
    } else {
        rel.column_stats
            .get(&col.name)
            .and_then(|s| s.null_frac)
            .map(f64::from)
    }?;
    if is_not_null {
        Some((1.0_f64 - null_frac).clamp(0.0, 1.0))
    } else {
        Some(null_frac.clamp(0.0, 1.0))
    }
}

/// Estimate the fraction of rows in `rel` matched by `expr` (`0.0..=1.0`), using synced
/// `pg_stats` (`histogram_bounds`, `most_common_vals`/`freqs`, `n_distinct`, `null_frac`)
/// and positive-sequence heuristics. Returns `None` when selectivity cannot be bounded safely.
fn estimate_predicate_selectivity(
    state: &crate::_internal::analysis::state::AnalysisState,
    expr: &ExprIr,
    rel: &crate::_internal::model::relation::RelationState,
    rows: u64,
) -> Option<f64> {
    if rows == 0 {
        return Some(0.0);
    }
    match strip_ir_casts(expr) {
        ExprIr::BinaryOp { left, op, right } => {
            let op_up = op.trim().to_ascii_uppercase();
            if op_up == "AND" {
                let mut conjuncts = Vec::new();
                flatten_and_conjuncts(expr, &mut conjuncts);
                type RangeBound = (&'static str, String);
                let mut range_bounds: std::collections::BTreeMap<
                    &str,
                    (Option<RangeBound>, Option<RangeBound>),
                > = std::collections::BTreeMap::new();
                let mut other_conjuncts: Vec<&ExprIr> = Vec::new();
                for c in conjuncts {
                    if let Some((col, rop, val)) = extract_range_bound(state, c, rel) {
                        let entry = range_bounds
                            .entry(col.name.as_str())
                            .or_insert((None, None));
                        if matches!(rop, ">" | ">=") {
                            let replace = match entry.0.as_ref() {
                                None => true,
                                Some((prev_op, prev)) => {
                                    match compare_stat_value_for_col(state, col, &val, prev)? {
                                        std::cmp::Ordering::Greater => true,
                                        std::cmp::Ordering::Equal => rop == ">" && *prev_op == ">=",
                                        std::cmp::Ordering::Less => false,
                                    }
                                }
                            };
                            if replace {
                                entry.0 = Some((rop, val));
                            }
                        } else {
                            let replace = match entry.1.as_ref() {
                                None => true,
                                Some((prev_op, prev)) => {
                                    match compare_stat_value_for_col(state, col, &val, prev)? {
                                        std::cmp::Ordering::Less => true,
                                        std::cmp::Ordering::Equal => rop == "<" && *prev_op == "<=",
                                        std::cmp::Ordering::Greater => false,
                                    }
                                }
                            };
                            if replace {
                                entry.1 = Some((rop, val));
                            }
                        }
                    } else {
                        other_conjuncts.push(c);
                    }
                }
                let mut combined = 1.0_f64;
                for (col_name, (lo_opt, hi_opt)) in range_bounds {
                    let col = rel.get_column(col_name)?;
                    let sel = match (lo_opt, hi_opt) {
                        (Some((lo_op, lo)), Some((hi_op, hi))) => estimate_between_selectivity(
                            state,
                            col,
                            rel,
                            &lo,
                            &hi,
                            false,
                            lo_op == ">=",
                            hi_op == "<=",
                            rows,
                        )?,
                        (Some((rop, lo)), None) => {
                            estimate_range_selectivity(state, col, rel, rop, &lo)?
                        }
                        (None, Some((rop, hi))) => {
                            estimate_range_selectivity(state, col, rel, rop, &hi)?
                        }
                        (None, None) => 1.0,
                    };
                    combined *= sel;
                }
                for c in other_conjuncts {
                    let sel = estimate_predicate_selectivity(state, c, rel, rows)?;
                    combined *= sel;
                }
                return Some(combined.clamp(0.0, 1.0));
            }
            if op_up == "OR" {
                return match (
                    estimate_predicate_selectivity(state, left, rel, rows),
                    estimate_predicate_selectivity(state, right, rel, rows),
                ) {
                    (Some(a), Some(b)) => Some((a + b - a * b).clamp(0.0, 1.0)),
                    _ => None,
                };
            }
            if op_up == "IS" || op_up == "IS NOT" {
                if let (Some(col), ExprIr::Literal(lit)) = (
                    extract_column_preserving_casts(left, rel),
                    strip_ir_casts(right),
                ) {
                    let lit_up = lit.trim().to_ascii_uppercase();
                    if lit_up == "NULL" {
                        return estimate_null_test_selectivity(col, rel, op_up == "IS NOT");
                    }
                    if matches!(lit_up.as_str(), "TRUE" | "FALSE") && column_is_boolean_type(col) {
                        let tested = if lit_up == "TRUE" { "true" } else { "false" };
                        let tested_sel = estimate_eq_selectivity(state, col, rel, tested, rows)?;
                        return if op_up == "IS" {
                            Some(tested_sel)
                        } else {
                            // `IS NOT TRUE` matches FALSE and NULL; `IS NOT FALSE` matches TRUE and NULL.
                            Some((1.0 - tested_sel).clamp(0.0, 1.0))
                        };
                    }
                }
                return None;
            }
            if op_up == "=" || op_up == "<>" || op_up == "!=" {
                let (col, val) = if let Some(col) = extract_column_preserving_casts(left, rel)
                    && let Some(val) = extract_literal_text(right)
                {
                    (col, val)
                } else if let Some(col) = extract_column_preserving_casts(right, rel)
                    && let Some(val) = extract_literal_text(left)
                {
                    (col, val)
                } else {
                    return None;
                };
                let eq_sel = estimate_eq_selectivity(state, col, rel, &val, rows)?;
                if op_up == "=" {
                    return Some(eq_sel);
                }
                let null_frac = rel
                    .column_stats
                    .get(&col.name)
                    .and_then(|s| s.null_frac)
                    .map(f64::from)
                    .unwrap_or(0.0)
                    .clamp(0.0, 1.0);
                return Some((1.0 - null_frac - eq_sel).clamp(0.0, 1.0));
            }
            if matches!(op_up.as_str(), ">" | ">=" | "<" | "<=") {
                let (col, eff_op, val) = extract_range_bound(state, expr, rel)?;
                return estimate_range_selectivity(state, col, rel, eff_op, &val);
            }
            if (op_up == "IN" || op_up == "NOT IN")
                && let Some(col) = extract_column_preserving_casts(left, rel)
            {
                let rhs = strip_ir_casts(right);
                let mut sum = 0.0_f64;
                let mut matched = false;
                let mut saw_null = false;
                if let ExprIr::FunctionCall { args, .. } = rhs
                    && !args.is_empty()
                {
                    let mut seen = HashSet::new();
                    for arg in args {
                        let stripped = strip_ir_casts(arg);
                        if matches!(stripped, ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("NULL"))
                        {
                            saw_null = true;
                            continue;
                        }
                        let val = extract_literal_text(arg)?;
                        if seen.insert(val.clone()) {
                            sum += estimate_eq_selectivity(state, col, rel, &val, rows)?;
                        }
                    }
                    matched = true;
                } else if let Some(val) = extract_literal_text(rhs) {
                    if matches!(rhs, ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("NULL"))
                    {
                        saw_null = true;
                    } else {
                        sum = estimate_eq_selectivity(state, col, rel, &val, rows)?;
                    }
                    matched = true;
                }
                if matched {
                    if op_up == "NOT IN" {
                        // In SQL 3-valued logic, `x NOT IN (..., NULL)` never evaluates to TRUE.
                        if saw_null {
                            return Some(0.0);
                        }
                        let non_null =
                            estimate_null_test_selectivity(col, rel, true).unwrap_or(1.0);
                        return Some((non_null - sum.min(non_null)).clamp(0.0, 1.0));
                    }
                    let non_null = estimate_null_test_selectivity(col, rel, true).unwrap_or(1.0);
                    return Some(sum.min(non_null).clamp(0.0, 1.0));
                }
            }
            None
        }
        ExprIr::FunctionCall { name, args }
            if matches!(
                name.as_str(),
                "<between>" | "<between_symmetric>" | "<not_between>" | "<not_between_symmetric>"
            ) && args.len() == 3 =>
        {
            let col = extract_column_preserving_casts(&args[0], rel)?;
            let lo = extract_literal_text(&args[1])?;
            let hi = extract_literal_text(&args[2])?;
            let symmetric = matches!(
                name.as_str(),
                "<between_symmetric>" | "<not_between_symmetric>"
            );
            let between_sel = estimate_between_selectivity(
                state, col, rel, &lo, &hi, symmetric, true, true, rows,
            )?;
            if matches!(name.as_str(), "<not_between>" | "<not_between_symmetric>") {
                let non_null = estimate_null_test_selectivity(col, rel, true).unwrap_or(1.0);
                Some((non_null - between_sel).clamp(0.0, 1.0))
            } else {
                Some(between_sel)
            }
        }
        ExprIr::FunctionCall { name, args }
            if matches!(name.as_str(), "<isnull>" | "<notnull>") && args.len() == 1 =>
        {
            let ExprIr::ColumnRef(c) = strip_ir_casts(&args[0]) else {
                return None;
            };
            let col = rel.get_column(column_ref_tail(c))?;
            estimate_null_test_selectivity(col, rel, name == "<notnull>")
        }
        ExprIr::ColumnRef(c) => {
            let col = rel.get_column(column_ref_tail(c))?;
            if column_is_boolean_type(col) {
                estimate_eq_selectivity(state, col, rel, "true", rows)
            } else {
                None
            }
        }
        ExprIr::UnaryOp { op, expr } => {
            let op_up = op.trim().to_ascii_uppercase();
            if op_up == "NOT" {
                // `NOT (col IN (..., NULL))` never evaluates to TRUE in SQL 3-valued logic.
                if let ExprIr::BinaryOp {
                    op: inner_op,
                    right,
                    ..
                } = strip_ir_casts(expr)
                    && inner_op.trim().eq_ignore_ascii_case("IN")
                {
                    let rhs = strip_ir_casts(right);
                    let rhs_has_null = match rhs {
                        ExprIr::FunctionCall { args, .. } => args.iter().any(|arg| {
                            matches!(strip_ir_casts(arg), ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("NULL"))
                        }),
                        ExprIr::Literal(lit) => lit.trim().eq_ignore_ascii_case("NULL"),
                        _ => false,
                    };
                    if rhs_has_null {
                        return Some(0.0);
                    }
                }
                if let Some(col) = extract_column_preserving_casts(expr, rel)
                    && column_is_boolean_type(col)
                {
                    return estimate_eq_selectivity(state, col, rel, "false", rows);
                }
                let inner = estimate_predicate_selectivity(state, expr, rel, rows)?;
                // SQL 3-valued logic: `NOT (UNKNOWN)` is still `UNKNOWN`, not `TRUE`.
                // Only take the full complement `1.0 - inner` when the inner predicate
                // cannot return UNKNOWN, or subtract the known single-column NULL fraction.
                let inner_cannot_be_unknown = match strip_ir_casts(expr) {
                    ExprIr::BinaryOp { op, .. }
                        if matches!(
                            op.trim().to_ascii_uppercase().as_str(),
                            "IS" | "IS NOT" | "IS DISTINCT FROM" | "IS NOT DISTINCT FROM"
                        ) =>
                    {
                        true
                    }
                    ExprIr::FunctionCall { name, .. }
                        if matches!(name.as_str(), "<isnull>" | "<notnull>") =>
                    {
                        true
                    }
                    ExprIr::UnaryOp { op, .. }
                        if matches!(
                            op.trim().to_ascii_uppercase().as_str(),
                            "IS NULL" | "IS NOT NULL"
                        ) =>
                    {
                        true
                    }
                    _ => false,
                };
                if inner_cannot_be_unknown {
                    return Some((1.0 - inner).clamp(0.0, 1.0));
                }
                if let Some(ref_cols) = expr.referenced_columns() {
                    if ref_cols.len() == 1 {
                        let col_name = column_ref_tail(ref_cols.iter().next()?);
                        let col = rel.get_column(col_name)?;
                        let null_frac = if !col.is_nullable {
                            0.0
                        } else {
                            rel.column_stats
                                .get(&col.name)
                                .and_then(|s| s.null_frac)
                                .map(f64::from)?
                                .clamp(0.0, 1.0)
                        };
                        return Some((1.0 - null_frac - inner).clamp(0.0, 1.0));
                    }
                    let all_non_null = !ref_cols.is_empty()
                        && ref_cols.iter().all(|c| {
                            rel.get_column(column_ref_tail(c)).is_some_and(|col| {
                                !col.is_nullable
                                    || rel
                                        .column_stats
                                        .get(&col.name)
                                        .and_then(|s| s.null_frac)
                                        .is_some_and(|nf| nf == 0.0)
                            })
                        });
                    if all_non_null {
                        return Some((1.0 - inner).clamp(0.0, 1.0));
                    }
                }
                return None;
            }
            if let ExprIr::ColumnRef(c) = strip_ir_casts(expr) {
                let col = rel.get_column(column_ref_tail(c))?;
                if op_up == "IS NULL" {
                    return estimate_null_test_selectivity(col, rel, false);
                }
                if op_up == "IS NOT NULL" {
                    return estimate_null_test_selectivity(col, rel, true);
                }
            }
            None
        }
        _ => None,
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::Dml(_))
    }

    /// Flags `UPDATE` and `DELETE` statements without a `WHERE` clause (or `FROM`/`USING` join) on non-empty tables.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let rel = context.pre_state().relations.get(&dml.target_id);

        if dml.kind == DmlKind::Insert {
            if rel.is_some_and(|r| r.persistence == Persistence::Temporary) {
                return Vec::new();
            }
            let Some(crate::_internal::analysis::facts::DmlInsertSourceFact::Select {
                definitely_empty: false,
                has_where,
                where_expr_ir,
                limit,
                has_grouping_or_distinct,
                ..
            }) = &dml.insert_source
            else {
                return Vec::new();
            };
            if *has_grouping_or_distinct && limit.is_none() {
                return Vec::new();
            }
            let best_src = dml
                .insert_source_relations
                .iter()
                .filter_map(|src_id| {
                    let src_rel = context.pre_state().relations.get(src_id)?;
                    if src_rel.persistence == Persistence::Temporary {
                        return None;
                    }
                    let src_rows = if src_rel.partition_type.is_some() {
                        let leaf_sum: u64 = context
                            .state()
                            .local
                            .graph
                            .partition_descendants(src_id)
                            .into_iter()
                            .filter_map(|child_id| {
                                let child = context.pre_state().relations.get(&child_id)?;
                                if child.partition_type.is_some() {
                                    None
                                } else {
                                    child.estimated_rows
                                }
                            })
                            .sum();
                        if leaf_sum > 0 {
                            leaf_sum
                        } else {
                            src_rel.estimated_rows?
                        }
                    } else {
                        src_rel.estimated_rows?
                    };
                    Some((src_id, src_rel, src_rows))
                })
                .max_by_key(|(_, _, r)| *r);
            let Some((src_id, src_rel, src_rows)) = best_src else {
                return Vec::new();
            };
            let base_rows = if !has_where {
                src_rows
            } else if dml.insert_source_relations.len() == 1
                && let Some(expr) = where_expr_ir
            {
                let src_cols: Vec<String> =
                    src_rel.columns.iter().map(|c| c.name.clone()).collect();
                if where_is_provably_nonselective_on_target(expr, &src_cols, Some(src_rel)) {
                    src_rows
                } else if let Some(sel) =
                    estimate_predicate_selectivity(context.state(), expr, src_rel, src_rows)
                {
                    (src_rows as f64 * sel).round() as u64
                } else {
                    return Vec::new();
                }
            } else {
                return Vec::new();
            };
            let effective_rows = if let Some(lim) = limit {
                base_rows.min(*lim)
            } else {
                base_rows
            };
            if effective_rows < tier2 {
                return Vec::new();
            }
            let tier = if effective_rows >= tier1 {
                ViolationTier::Tier1
            } else {
                ViolationTier::Tier2
            };
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: dml.target_id.to_string(),
                tier,
                reason: format!(
                    "Bulk INSERT ... SELECT into \"{}\" copies ~{effective_rows} rows from \"{src_id}\" in one transaction, generating heavy WAL and holding locks",
                    dml.target_id
                ),
                recipe: "Batch large INSERT ... SELECT backfills in bounded chunks (e.g. primary-key ranges or LIMIT batches) across separate transactions.",
                dedup_key: None,
                sql: None,
            }];
        }

        if dml.kind == DmlKind::Merge {
            if rel.is_some_and(|r| r.generation > 0 || r.persistence == Persistence::Temporary) {
                return Vec::new();
            }
            let has_mutating_action = dml
                .merge_actions
                .iter()
                .any(|a| !matches!(a, DmlMergeActionFact::DoNothing));
            if !has_mutating_action {
                return Vec::new();
            }
            let has_insert = dml
                .merge_actions
                .iter()
                .any(|a| matches!(a, DmlMergeActionFact::Insert { .. }));
            let Some(crate::_internal::analysis::facts::DmlInsertSourceFact::Select {
                definitely_empty: false,
                has_where,
                where_expr_ir,
                limit,
                has_grouping_or_distinct,
                ..
            }) = &dml.insert_source
            else {
                return Vec::new();
            };
            if *has_grouping_or_distinct && limit.is_none() {
                return Vec::new();
            }
            let best_src = dml
                .insert_source_relations
                .iter()
                .filter_map(|src_id| {
                    let src_rel = context.pre_state().relations.get(src_id)?;
                    if src_rel.persistence == Persistence::Temporary {
                        return None;
                    }
                    let src_rows = context.state().effective_estimated_rows(src_id, src_rel)?;
                    Some((src_id, src_rel, src_rows))
                })
                .max_by_key(|(_, _, r)| *r);
            let Some((src_id, src_rel, src_rows)) = best_src else {
                return Vec::new();
            };
            let base_src_rows = if !has_where {
                src_rows
            } else if dml.insert_source_relations.len() == 1
                && let Some(expr) = where_expr_ir
            {
                let src_cols: Vec<String> =
                    src_rel.columns.iter().map(|c| c.name.clone()).collect();
                if where_is_provably_nonselective_on_target(expr, &src_cols, Some(src_rel)) {
                    src_rows
                } else if let Some(sel) =
                    estimate_predicate_selectivity(context.state(), expr, src_rel, src_rows)
                {
                    (src_rows as f64 * sel).round() as u64
                } else {
                    return Vec::new();
                }
            } else {
                return Vec::new();
            };
            let bounded_src = if let Some(lim) = limit {
                base_src_rows.min(*lim)
            } else {
                base_src_rows
            };
            let effective_rows = if has_insert {
                bounded_src
            } else if let Some(target_rows) =
                rel.and_then(|r| context.state().effective_estimated_rows(&dml.target_id, r))
            {
                bounded_src.min(target_rows)
            } else {
                bounded_src
            };
            if effective_rows < tier2 {
                return Vec::new();
            }
            let tier = if effective_rows >= tier1 {
                ViolationTier::Tier1
            } else {
                ViolationTier::Tier2
            };
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: dml.target_id.to_string(),
                tier,
                reason: format!(
                    "Unbounded MERGE into \"{}\" using \"{src_id}\" may mutate ~{effective_rows} rows in one transaction, holding row locks and generating heavy WAL",
                    dml.target_id
                ),
                recipe: "Batch large MERGE operations across bounded key ranges or LIMIT chunks in separate transactions.",
                dedup_key: None,
                sql: None,
            }];
        }

        if !matches!(dml.kind, DmlKind::Update | DmlKind::Delete) || dml.where_is_const_false {
            return Vec::new();
        }
        let has_selective_target_where = dml.has_where
            && !dml.predicate_target_columns.is_empty()
            && !dml.where_expr_ir.as_ref().is_some_and(|expr| {
                where_is_provably_nonselective_on_target(expr, &dml.predicate_target_columns, rel)
            });
        if has_selective_target_where {
            let pre_rel = context.pre_state().relations.get(&dml.target_id).or(rel);
            let only_on_inheritance_parent = dml.only
                && pre_rel.is_some_and(|r| r.partition_type.is_none())
                && !context
                    .state()
                    .inherited_descendants(&dml.target_id)
                    .is_empty();
            if let Some(rel) = pre_rel
                && !only_on_inheritance_parent
                && rel.generation == 0
                && rel.persistence != Persistence::Temporary
                && let Some(rows) = context
                    .state()
                    .effective_estimated_rows(&dml.target_id, rel)
                && let Some(expr) = &dml.where_expr_ir
                && let Some(sel) = estimate_predicate_selectivity(context.state(), expr, rel, rows)
                    .or_else(|| {
                        if rel.partition_type.is_none() || rows == 0 {
                            return None;
                        }
                        let mut weighted_matched = 0.0_f64;
                        let mut covered_rows = 0u64;
                        for leaf_id in context
                            .state()
                            .local
                            .graph
                            .partition_descendants(&dml.target_id)
                        {
                            let Some(leaf_rel) = context.pre_state().relations.get(&leaf_id) else {
                                continue;
                            };
                            if leaf_rel.partition_type.is_some()
                                || leaf_rel.generation > 0
                                || leaf_rel.persistence == Persistence::Temporary
                            {
                                continue;
                            }
                            let Some(leaf_rows) = leaf_rel.estimated_rows else {
                                continue;
                            };
                            if leaf_rows == 0 {
                                continue;
                            }
                            if let Some(leaf_sel) = estimate_predicate_selectivity(
                                context.state(),
                                expr,
                                leaf_rel,
                                leaf_rows,
                            ) {
                                weighted_matched += (leaf_rows as f64) * leaf_sel;
                                covered_rows = covered_rows.saturating_add(leaf_rows);
                            }
                        }
                        if covered_rows > 0 {
                            Some((weighted_matched / (covered_rows as f64)).clamp(0.0, 1.0))
                        } else {
                            None
                        }
                    })
            {
                let estimated_affected = (rows as f64 * sel).round() as u64;
                if estimated_affected >= tier2 {
                    let tier = if estimated_affected >= tier1 {
                        ViolationTier::Tier1
                    } else {
                        ViolationTier::Tier2
                    };
                    let op = match dml.kind {
                        DmlKind::Update => "UPDATE",
                        DmlKind::Delete => "DELETE",
                        _ => unreachable!(),
                    };
                    let pct = (sel * 100.0).clamp(0.0, 100.0);
                    return vec![Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: dml.target_id.to_string(),
                        tier,
                        reason: format!(
                            "Large {op} on table \"{}\" matches ~{estimated_affected} of ~{rows} rows ({pct:.0}% selectivity), locking and rewriting a large portion of the table in one transaction",
                            dml.target_id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    }];
                }
            }
            return Vec::new();
        }
        if rel.is_some_and(|r| r.generation > 0 || r.persistence == Persistence::Temporary) {
            return Vec::new();
        }

        let (tier, row_desc) =
            match rel.and_then(|r| context.state().effective_estimated_rows(&dml.target_id, r)) {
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
                // Only treat a branch as indexed if an indexed column appears in a
                // sargable position inside that branch (e.g. `abs(id) = 2` or `id <> 5`
                // cannot use a B-tree index on `id`).
                match other {
                    ExprIr::BinaryOp { op, left, right } => {
                        let op_up = op.trim().to_ascii_uppercase();
                        if matches!(
                            op_up.as_str(),
                            "=" | "<" | "<=" | ">" | ">=" | "IN" | "BETWEEN" | "IS" | "LIKE"
                        ) {
                            let mut left_cols = Vec::new();
                            let mut right_cols = Vec::new();
                            Self::collect_column_tails(left, &mut left_cols);
                            Self::collect_column_tails(right, &mut right_cols);
                            let left_ok = right_cols.is_empty()
                                && matches!(strip_ir_casts(left), ExprIr::ColumnRef(c) if supported_index_cols.contains(column_ref_tail(c)));
                            let right_ok = left_cols.is_empty()
                                && matches!(strip_ir_casts(right), ExprIr::ColumnRef(c) if supported_index_cols.contains(column_ref_tail(c)));
                            left_ok || right_ok
                        } else {
                            false
                        }
                    }
                    ExprIr::FunctionCall { name, args }
                        if matches!(name.as_str(), "<between>" | "<between_symmetric>")
                            && args.len() == 3 =>
                    {
                        matches!(strip_ir_casts(&args[0]), ExprIr::ColumnRef(c) if supported_index_cols.contains(column_ref_tail(c)))
                    }
                    ExprIr::ColumnRef(c) => supported_index_cols.contains(column_ref_tail(c)),
                    ExprIr::FunctionCall { name, args }
                        if name == "<isnull>" && args.len() == 1 =>
                    {
                        matches!(strip_ir_casts(&args[0]), ExprIr::ColumnRef(c) if supported_index_cols.contains(column_ref_tail(c)))
                    }
                    _ => false,
                }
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Dml(dml)
                if matches!(dml.kind, DmlKind::Update | DmlKind::Delete | DmlKind::Merge)
                    && !dml.predicate_target_columns.is_empty()
        )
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
        let Some(rows) = context
            .state()
            .effective_estimated_rows(&dml.target_id, rel)
        else {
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
        let composite_target_cols: HashSet<&str> = rel
            .columns
            .iter()
            .filter(|c| {
                c.data_type.as_deref().is_some_and(|ty| {
                    let low = ty.trim().to_ascii_lowercase();
                    !matches!(
                        low.as_str(),
                        "smallint"
                            | "int2"
                            | "integer"
                            | "int"
                            | "int4"
                            | "bigint"
                            | "int8"
                            | "real"
                            | "float4"
                            | "double precision"
                            | "float8"
                            | "numeric"
                            | "decimal"
                            | "text"
                            | "varchar"
                            | "character varying"
                            | "char"
                            | "character"
                            | "bpchar"
                            | "boolean"
                            | "bool"
                            | "uuid"
                            | "bytea"
                            | "date"
                            | "time"
                            | "timetz"
                            | "timestamp"
                            | "timestamptz"
                            | "timestamp without time zone"
                            | "timestamp with time zone"
                            | "interval"
                            | "json"
                            | "jsonb"
                            | "inet"
                            | "cidr"
                            | "macaddr"
                    ) && !low.starts_with("character varying(")
                        && !low.starts_with("varchar(")
                        && !low.starts_with("numeric(")
                        && !low.starts_with("timestamp(")
                })
            })
            .map(|c| c.name.as_str())
            .collect();
        // A column wrapped in a cast (e.g. `id::text = '42'`) or function call (`abs(id) = 42`)
        // cannot use a plain column B-tree index; only bare column references are sargable.
        // In multi-table DML (`DELETE ... USING` / `UPDATE ... FROM`), join predicates like
        // `events.user_id = u.id` compare a target column against a joined relation's column
        // (represented as `<field>(ColumnRef("u"), Literal("id"))` after target-alias
        // normalization) and CAN use an index on `events.user_id` via nested-loop / index join.
        fn expr_has_target_column_ref(
            expr: &crate::_internal::analysis::expr_ir::ExprIr,
            target_cols: &HashSet<&str>,
            composite_target_cols: &HashSet<&str>,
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
                    // a composite column of the target table (e.g. `(target_col).field`), not a
                    // joined table/alias that happens to share a name with a scalar column.
                    args.first().is_some_and(|base| match base {
                        ExprIr::ColumnRef(c) => {
                            if has_from_or_using {
                                composite_target_cols.contains(c.as_str())
                            } else {
                                target_cols.contains(c.as_str())
                            }
                        }
                        other => expr_has_target_column_ref(
                            other,
                            target_cols,
                            composite_target_cols,
                            has_from_or_using,
                        ),
                    })
                }
                ExprIr::BinaryOp { left, right, .. } => {
                    expr_has_target_column_ref(
                        left,
                        target_cols,
                        composite_target_cols,
                        has_from_or_using,
                    ) || expr_has_target_column_ref(
                        right,
                        target_cols,
                        composite_target_cols,
                        has_from_or_using,
                    )
                }
                ExprIr::UnaryOp { expr, .. } | ExprIr::Cast { expr, .. } => {
                    expr_has_target_column_ref(
                        expr,
                        target_cols,
                        composite_target_cols,
                        has_from_or_using,
                    )
                }
                ExprIr::FunctionCall { args, .. } => args.iter().any(|a| {
                    expr_has_target_column_ref(
                        a,
                        target_cols,
                        composite_target_cols,
                        has_from_or_using,
                    )
                }),
                ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => false,
            }
        }
        fn collect_bare_sargable_cols(
            expr: &crate::_internal::analysis::expr_ir::ExprIr,
            target_cols: &HashSet<&str>,
            composite_target_cols: &HashSet<&str>,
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
                            composite_target_cols,
                            has_from_or_using,
                            out,
                            prefix_like_out,
                        );
                        collect_bare_sargable_cols(
                            right,
                            target_cols,
                            composite_target_cols,
                            has_from_or_using,
                            out,
                            prefix_like_out,
                        );
                    } else if op_up == "LIKE" {
                        if let (ExprIr::ColumnRef(c), ExprIr::Literal(lit)) =
                            (left.as_ref(), right.as_ref())
                            && let Some(unquoted) = decode_sql_string_literal(lit.trim())
                        {
                            if !unquoted.contains('%')
                                && !unquoted.contains('_')
                                && !unquoted.contains('\\')
                            {
                                // Wildcard-free LIKE is equivalent to equality and can use
                                // a standard B-tree index without pattern_ops or C collation.
                                out.insert(c.clone());
                            } else if !unquoted.is_empty()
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
                        if let ExprIr::ColumnRef(c) = left.as_ref()
                            && !expr_has_target_column_ref(
                                right,
                                target_cols,
                                composite_target_cols,
                                has_from_or_using,
                            )
                        {
                            out.insert(c.clone());
                        }
                        if let ExprIr::ColumnRef(c) = right.as_ref()
                            && !expr_has_target_column_ref(
                                left,
                                target_cols,
                                composite_target_cols,
                                has_from_or_using,
                            )
                        {
                            out.insert(c.clone());
                        }
                    }
                }
                ExprIr::FunctionCall { name, args }
                    if matches!(name.as_str(), "<between>" | "<between_symmetric>")
                        && args.len() == 3 =>
                {
                    if let ExprIr::ColumnRef(c) = &args[0]
                        && !expr_has_target_column_ref(
                            &args[1],
                            target_cols,
                            composite_target_cols,
                            has_from_or_using,
                        )
                        && !expr_has_target_column_ref(
                            &args[2],
                            target_cols,
                            composite_target_cols,
                            has_from_or_using,
                        )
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
                        if let ExprIr::ColumnRef(c) = left.as_ref()
                            && !expr_has_target_column_ref(
                                right,
                                target_cols,
                                composite_target_cols,
                                has_from_or_using,
                            )
                        {
                            out.insert(c.clone());
                        }
                        if let ExprIr::ColumnRef(c) = right.as_ref()
                            && !expr_has_target_column_ref(
                                left,
                                target_cols,
                                composite_target_cols,
                                has_from_or_using,
                            )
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
                &composite_target_cols,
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
            if let Some(first_key) = definition.keys.first()
                && let crate::_internal::model::index::IndexKeyKind::Column(col) = &first_key.kind
                && col_is_sargable_for_key(col.as_str(), Some(first_key))
            {
                supported_index_cols.insert(col.clone());
            }
            let pg_version = context
                .state()
                .pg_version_num
                .or_else(|| context.config().assume_pg_version.map(|v| v * 10_000))
                .unwrap_or(160_000);
            let leading_allows_skip_scan = definition.keys.first().is_some_and(|first_key| {
                let crate::_internal::model::index::IndexKeyKind::Column(first_col) =
                    &first_key.kind
                else {
                    return false;
                };
                match rel.column_stats.get(first_col).and_then(|s| s.n_distinct) {
                    Some(nd) if nd < 0.0 => (-f64::from(nd) * (rows as f64)) <= 100.0,
                    Some(nd) if nd > 0.0 => f64::from(nd) <= 100.0,
                    _ => false,
                }
            });
            if pg_version >= 180_000
                && definition.keys.len() >= 2
                && leading_allows_skip_scan
                && definition
                    .method
                    .as_deref()
                    .unwrap_or("btree")
                    .eq_ignore_ascii_case("btree")
                && let Some(second_key) = definition.keys.get(1)
                && let crate::_internal::model::index::IndexKeyKind::Column(col) = &second_key.kind
                && col_is_sargable_for_key(col.as_str(), Some(second_key))
            {
                supported_index_cols.insert(col.clone());
            }
            let is_hash = definition
                .method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("hash"));
            let is_non_btree = definition.method.as_deref().is_some_and(|m| {
                !m.eq_ignore_ascii_case("btree") && !m.eq_ignore_ascii_case("hash")
            });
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
            if is_hash {
                fn has_hash_equality_on_col(
                    e: &crate::_internal::analysis::expr_ir::ExprIr,
                    col: &str,
                ) -> bool {
                    match e {
                        crate::_internal::analysis::expr_ir::ExprIr::BinaryOp {
                            op,
                            left,
                            right,
                        } => {
                            let op_up = op.trim().to_ascii_uppercase();
                            if op_up == "AND" || op_up == "OR" {
                                has_hash_equality_on_col(left, col)
                                    || has_hash_equality_on_col(right, col)
                            } else if op_up == "=" || op_up == "IN" {
                                matches!(strip_ir_casts(left), ExprIr::ColumnRef(c) if column_ref_tail(c) == col)
                                    || (op_up == "="
                                        && matches!(strip_ir_casts(right), ExprIr::ColumnRef(c) if column_ref_tail(c) == col))
                            } else {
                                false
                            }
                        }
                        crate::_internal::analysis::expr_ir::ExprIr::Cast { expr, .. } => {
                            has_hash_equality_on_col(expr, col)
                        }
                        _ => false,
                    }
                }
                for c in dependency_columns {
                    if pred_set.contains(c.as_str())
                        && dml
                            .where_expr_ir
                            .as_ref()
                            .is_some_and(|expr| has_hash_equality_on_col(expr, c))
                    {
                        supported_index_cols.insert(c.clone());
                    }
                }
            } else if is_non_btree {
                for c in definition.key_column_names() {
                    if pred_set.contains(c.as_str()) {
                        supported_index_cols.insert(c);
                    }
                }
            } else if definition.has_expression_keys() && where_calls_fn {
                // Only mark a column covered by an expression index when the WHERE clause
                // passes that column to a function call and the index key is an expression.
                fn collect_fn_arg_cols(
                    e: &crate::_internal::analysis::expr_ir::ExprIr,
                    in_fn: bool,
                    out: &mut HashSet<String>,
                ) {
                    match e {
                        crate::_internal::analysis::expr_ir::ExprIr::FunctionCall {
                            args, ..
                        } => {
                            for arg in args {
                                collect_fn_arg_cols(arg, true, out);
                            }
                        }
                        crate::_internal::analysis::expr_ir::ExprIr::ColumnRef(c) if in_fn => {
                            out.insert(column_ref_tail(c).to_string());
                        }
                        crate::_internal::analysis::expr_ir::ExprIr::BinaryOp {
                            left,
                            right,
                            ..
                        } => {
                            collect_fn_arg_cols(left, in_fn, out);
                            collect_fn_arg_cols(right, in_fn, out);
                        }
                        crate::_internal::analysis::expr_ir::ExprIr::UnaryOp { expr, .. }
                        | crate::_internal::analysis::expr_ir::ExprIr::Cast { expr, .. } => {
                            collect_fn_arg_cols(expr, in_fn, out);
                        }
                        _ => {}
                    }
                }
                let mut where_fn_cols = HashSet::new();
                if let Some(expr) = dml.where_expr_ir.as_ref() {
                    collect_fn_arg_cols(expr, false, &mut where_fn_cols);
                }
                let plain_key_cols: HashSet<String> =
                    definition.key_column_names().into_iter().collect();
                for c in dependency_columns {
                    if pred_set.contains(c.as_str())
                        && where_fn_cols.contains(c.as_str())
                        && !plain_key_cols.contains(c.as_str())
                    {
                        supported_index_cols.insert(c.clone());
                    }
                }
            }
        }
        // PostgreSQL executes bare ctid equality/range/IN predicates via Tid Scan
        // or Tid Range Scan without a B-tree index.
        fn is_ctid_ref(expr: &crate::_internal::analysis::expr_ir::ExprIr) -> bool {
            matches!(
                expr,
                crate::_internal::analysis::expr_ir::ExprIr::ColumnRef(c)
                    if column_ref_tail(c) == "ctid"
            )
        }
        fn has_tid_scan_predicate(expr: &crate::_internal::analysis::expr_ir::ExprIr) -> bool {
            use crate::_internal::analysis::expr_ir::ExprIr;
            match expr {
                ExprIr::BinaryOp { op, left, right } => {
                    let op_up = op.trim().to_ascii_uppercase();
                    if matches!(op_up.as_str(), "AND" | "OR") {
                        has_tid_scan_predicate(left) || has_tid_scan_predicate(right)
                    } else if matches!(op_up.as_str(), "=" | "<" | "<=" | ">" | ">=" | "IN") {
                        (is_ctid_ref(left) && !is_ctid_ref(right))
                            || (is_ctid_ref(right) && !is_ctid_ref(left))
                    } else {
                        false
                    }
                }
                ExprIr::FunctionCall { name, args }
                    if matches!(name.as_str(), "<between>" | "<between_symmetric>")
                        && args.len() == 3 =>
                {
                    is_ctid_ref(&args[0])
                }
                _ => false,
            }
        }
        if pred_set.contains("ctid")
            && dml
                .where_expr_ir
                .as_ref()
                .is_some_and(has_tid_scan_predicate)
        {
            supported_index_cols.insert("ctid".to_string());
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Dml(dml)
                if matches!(dml.kind, DmlKind::Update | DmlKind::Delete | DmlKind::Merge)
                    || dml.on_conflict.as_ref().is_some_and(|oc| matches!(
                        oc.action,
                        DmlConflictActionFact::DoUpdate {
                            where_is_const_false: false,
                            ..
                        }
                    ))
        )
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
                if let Some(cname) = constraint_name
                    && context
                        .pre_state()
                        .constraints
                        .get(&(child_id.clone(), cname.clone()))
                        .is_some_and(|c| !c.enforced)
                {
                    continue;
                }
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

                let Some(child_rows) = context
                    .state()
                    .effective_estimated_rows(child_id, child_rel)
                else {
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
                    let method_supports_fk = match definition.method.as_deref() {
                        None => true,
                        Some(m) if m.eq_ignore_ascii_case("btree") => true,
                        Some(m) if m.eq_ignore_ascii_case("hash") => fk_col_set.len() == 1,
                        Some(_) => false,
                    };
                    if (!definition.is_usable() && !definition.unestablished)
                        || !method_supports_fk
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

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Dml(dml)
                if dml.kind == DmlKind::Delete
                    || dml
                        .merge_actions
                        .iter()
                        .any(|a| matches!(a, DmlMergeActionFact::Delete))
        )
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
                if context
                    .pre_state()
                    .constraints
                    .get(&(child_id.clone(), cname.clone()))
                    .is_some_and(|c| !c.enforced)
                {
                    continue;
                }
                let Some(child_rel) = context.pre_state().relations.get(child_id) else {
                    continue;
                };
                if !child_rel.on_delete_cascade_fks.contains(cname) {
                    continue;
                }
                if visited.insert(child_id.clone()) {
                    raw_cascaded.push((
                        child_id.clone(),
                        context
                            .state()
                            .effective_estimated_rows(child_id, child_rel),
                    ));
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
    fn extract_targets(context: &RuleContext<'_>) -> Option<(Vec<ObjectId>, bool, bool)> {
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
            return None;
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
            Mutation::DropTable(dt) => (dt.ids.clone(), false),
            Mutation::Reindex {
                target:
                    Some(crate::_internal::analysis::mutations::ReindexTargetMutation::Table(id)),
                concurrently: false,
            } => (vec![id.clone()], false),
            Mutation::RefreshMaterializedView(rmv) if !rmv.concurrently => {
                (vec![rmv.id.clone()], false)
            }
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
            return None;
        }
        Some((targets, current_is_dml, is_validate_after_strong_lock))
    }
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
                    StateChange::TransactionTableActivity { id, is_dml, .. }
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

    /// Returns the strongest table lock mode already acquired on `table_id`
    /// earlier in the current transaction (following any renames).
    pub(crate) fn strongest_prior_lock_on(
        state: &crate::_internal::analysis::state::AnalysisState,
        table_id: &ObjectId,
    ) -> Option<crate::_internal::analysis::facts::LockModeFact> {
        let mut matching_ids = HashSet::from([table_id.clone()]);
        let mut strongest: Option<crate::_internal::analysis::facts::LockModeFact> = None;
        for frame in state.local.transactions.iter().rev() {
            for change in frame.undo_log.iter().rev() {
                match change {
                    StateChange::RelationRename { old_id, new_id, .. } => {
                        if matching_ids.remove(new_id) {
                            matching_ids.insert(old_id.clone());
                        }
                    }
                    StateChange::TransactionTableActivity {
                        id,
                        is_dml: false,
                        lock_mode: Some(mode),
                        ..
                    } if matching_ids.contains(id)
                        && strongest
                            .is_none_or(|cur| mode.severity_rank() > cur.severity_rank()) =>
                    {
                        strongest = Some(*mode);
                    }
                    _ => {}
                }
            }
        }
        strongest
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
        let (targets, current_is_dml, is_validate_after_strong_lock) =
            Self::extract_targets(context)?;
        let missing_scoped_target = targets.iter().any(|table_id| {
            table_id.schema != "pg_temp"
                && !context.pre_state().relations.contains_key(table_id)
                && (is_validate_after_strong_lock
                    || Self::transaction_has_prior_activity_on(
                        context.state(),
                        table_id,
                        !current_is_dml,
                    ))
        });
        missing_scoped_target.then_some(cause)
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::Dml(_)
            | Mutation::AlterTable(_)
            | Mutation::DropTable(_)
            | Mutation::Truncate(_)
            | Mutation::Rename(_)
            | Mutation::CreateTrigger(_)
            | Mutation::DropTrigger(_)
            | Mutation::RenameTrigger(_)
            | Mutation::CreatePolicy(_)
            | Mutation::AlterPolicy(_)
            | Mutation::DropPolicy(_)
            | Mutation::CreateRule(_)
            | Mutation::AlterRule(_)
            | Mutation::DropRule(_) => true,
            Mutation::LockTable(l) => l.mode.blocks_writes(),
            Mutation::Cluster(c) => c.table.is_some(),
            Mutation::CreateIndex(c) => !c.concurrently,
            Mutation::DropIndex(d) => !d.concurrently,
            Mutation::Reindex {
                concurrently: false,
                ..
            } => true,
            Mutation::RefreshMaterializedView(r) => !r.concurrently,
            _ => false,
        }
    }

    /// Flags DML statements executed inside a transaction block after an earlier statement in the same
    /// transaction acquired an `ACCESS EXCLUSIVE` lock on a pre-existing table, prolonging the lock window.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() {
            return Vec::new();
        }
        let Some((targets, current_is_dml, is_validate_after_strong_lock)) =
            Self::extract_targets(context)
        else {
            return Vec::new();
        };

        let tier1 = context.config().rule_tier1_threshold(self.id());
        let tier2 = context.config().rule_tier2_threshold(self.id());
        let mut seen_tables = HashSet::new();
        let mut violations = Vec::new();

        for table_id in &targets {
            if !seen_tables.insert(table_id.clone()) {
                continue;
            }
            let (rows, baseline_missing) = match context.pre_state().relations.get(table_id) {
                Some(rel) => {
                    if rel.generation > 0 || rel.persistence == Persistence::Temporary {
                        continue;
                    }
                    let Some(r) = context.state().effective_estimated_rows(table_id, rel) else {
                        continue;
                    };
                    (r, false)
                }
                None => {
                    if context.state().baseline_is_available() || table_id.schema == "pg_temp" {
                        continue;
                    }
                    (context.config().default_rows, true)
                }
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
            let reason = if baseline_missing {
                format!(
                    "Combining strong-lock DDL and DML on table \"{table_id}\" in the same transaction holds table locks across the entire data modification{}",
                    crate::_internal::rules::UNKNOWN_ROW_COUNT_SUFFIX
                )
            } else {
                format!(
                    "Combining strong-lock DDL and DML on table \"{table_id}\" (~{rows} rows) in the same transaction holds table locks across the entire data modification"
                )
            };
            violations.push(Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind: ObjectKind::Table,
                object_name: table_id.to_string(),
                tier,
                reason,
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

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::Sleep { .. })
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        let Mutation::Sleep { function } = context.mutation() else {
            return Vec::new();
        };
        if !context.state().in_transaction() {
            if !context.state().local.statement_dml_targets.is_empty() {
                let names = context
                    .state()
                    .local
                    .statement_dml_targets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: context.state().local.statement_dml_targets[0].to_string(),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Calling {function}() inside a DML statement while holding row locks on {names} prolongs lock contention"
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
            if !context.state().local.script_locked_tables.is_empty() {
                let names = context
                    .state()
                    .local
                    .script_locked_tables
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: context.state().local.script_locked_tables[0].to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Calling {function}() after DDL/LOCK statements on {names} without an intervening COMMIT holds table locks if the migration runner wraps the file in an implicit transaction"
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
            if !context.state().local.script_dml_targets.is_empty() {
                let names = context
                    .state()
                    .local
                    .script_dml_targets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: context.state().local.script_dml_targets[0].to_string(),
                    tier: ViolationTier::Tier2,
                    reason: format!(
                        "Calling {function}() after DML on {names} without an intervening COMMIT holds row locks if the migration runner wraps the file in an implicit transaction"
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
            return Vec::new();
        }
        let mut locked_tables: Vec<ObjectId> = Vec::new();
        let mut dml_tables: Vec<ObjectId> = Vec::new();
        for frame in &context.state().local.transactions {
            for change in &frame.undo_log {
                if let StateChange::TransactionTableActivity {
                    id,
                    is_dml,
                    is_temp_or_new: recorded_temp_or_new,
                    ..
                } = change
                {
                    let is_temp_or_new = *recorded_temp_or_new
                        || id.schema == "pg_temp"
                        || matches!(
                            context.state().local.relations.get(id),
                            Some(crate::_internal::model::relation::RelationOverlay::Present(r))
                                if r.persistence == Persistence::Temporary || r.generation > 0
                        );
                    if is_temp_or_new {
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

pub(crate) struct QuadraticOffsetBackfillRule;

impl Rule for QuadraticOffsetBackfillRule {
    fn id(&self) -> &'static str {
        "quadratic-offset-backfill"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Replace LIMIT/OFFSET pagination in migration backfills with keyset cursor pagination (WHERE id > $last ORDER BY id LIMIT N) or ctid range batching to avoid O(N^2) table scans."
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(mutation, Mutation::Dml(dml) if dml.has_nonzero_offset)
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let Mutation::Dml(dml) = context.mutation() else {
            return Vec::new();
        };
        if !dml.has_nonzero_offset {
            return Vec::new();
        }
        if let Some(rel) = context.pre_state().relations.get(&dml.target_id)
            && rel.persistence == Persistence::Temporary
        {
            return Vec::new();
        }
        vec![Violation {
            source_range: None,
            rule_id: self.id(),
            object_kind: ObjectKind::Table,
            object_name: dml.target_id.to_string(),
            tier: self.default_tier(),
            reason: format!(
                "{:?} on {} uses a non-zero OFFSET clause, which degrades quadratically (O(N^2)) during batched backfills as PostgreSQL scans and discards prior rows",
                dml.kind, dml.target_id
            ),
            recipe: self.recipe(),
            dedup_key: None,
            sql: None,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_extended_sql_string_literals_and_rejects_multi_target_input() {
        assert_eq!(decode_sql_string_literal("'hello'"), Some("hello".into()));
        assert_eq!(
            decode_sql_string_literal("E'line1\\nline2'"),
            Some("line1\nline2".into())
        );
        assert_eq!(
            decode_sql_string_literal("$$foo'bar$$"),
            Some("foo'bar".into())
        );
        assert_eq!(
            decode_sql_string_literal("U&'d\\0061t\\+000061'"),
            Some("data".into())
        );
        assert_eq!(decode_sql_string_literal("'a', 'b'"), None);
        assert_eq!(decode_sql_string_literal("42"), None);
    }

    #[test]
    fn parses_pg16_underscore_and_radix_numeric_literals() {
        assert_eq!(parse_numeric_value("1_000"), Some(1000.0));
        assert_eq!(parse_numeric_value("0x10"), Some(16.0));
        assert_eq!(parse_numeric_value("0o20"), Some(16.0));
        assert_eq!(parse_numeric_value("0b1010"), Some(10.0));
        assert_eq!(parse_numeric_value("-0x10"), Some(-16.0));
        assert_eq!(parse_numeric_value("1, 2"), None);
    }
}
