//! Lightweight intermediate representation ([`ExprIr`]) for SQL expressions.
//!
//! Used across column defaults, `CHECK` constraints, index keys/predicates, generated columns,
//! row filters, and `WHERE` clauses to extract referenced columns, propagate column renames,
//! and detect volatile default functions (`random()`, `clock_timestamp()`, `gen_random_uuid()`, etc.).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Normalized tree representation of a SQL expression.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum ExprIr {
    Literal(String),
    ColumnRef(String),
    FunctionCall {
        name: String,
        args: Vec<ExprIr>,
    },
    BinaryOp {
        left: Box<ExprIr>,
        op: String,
        right: Box<ExprIr>,
    },
    Cast {
        expr: Box<ExprIr>,
        target_type: String,
    },
    Sentinel(String),
    Omitted,
    UnaryOp {
        op: String,
        expr: Box<ExprIr>,
    },
}

impl ExprIr {
    /// Extracts routine references from all `FunctionCall` nodes in this expression.
    pub(crate) fn extract_routine_refs(
        &self,
    ) -> Vec<crate::_internal::analysis::facts::RoutineReferenceFact> {
        fn walk(
            expr: &ExprIr,
            out: &mut Vec<crate::_internal::analysis::facts::RoutineReferenceFact>,
        ) {
            match expr {
                ExprIr::FunctionCall { name, args } => {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        let qname = if let Some((schema, bare)) = trimmed.split_once('.') {
                            crate::_internal::ast::identifiers::QualifiedName {
                                schema: Some(crate::_internal::ast::identifiers::Ident::new(
                                    schema.trim_matches('"'),
                                    schema.starts_with('"'),
                                )),
                                name: crate::_internal::ast::identifiers::Ident::new(
                                    bare.trim_matches('"'),
                                    bare.starts_with('"'),
                                ),
                            }
                        } else {
                            crate::_internal::ast::identifiers::QualifiedName {
                                schema: None,
                                name: crate::_internal::ast::identifiers::Ident::new(
                                    trimmed.trim_matches('"'),
                                    trimmed.starts_with('"'),
                                ),
                            }
                        };
                        out.push(crate::_internal::analysis::facts::RoutineReferenceFact {
                            name: qname,
                            argument_types: args.is_empty().then(Vec::new),
                            aggregate_only_clause: None,
                        });
                    }
                    for arg in args {
                        walk(arg, out);
                    }
                }
                ExprIr::BinaryOp { left, right, .. } => {
                    walk(left, out);
                    walk(right, out);
                }
                ExprIr::UnaryOp { expr, .. } | ExprIr::Cast { expr, .. } => walk(expr, out),
                _ => {}
            }
        }
        let mut out = Vec::new();
        walk(self, &mut out);
        out
    }

    /// Returns `true` if this expression tree invokes `bare_name` (unqualified or qualified with `schema`).
    pub(crate) fn calls_function(&self, schema: &str, bare_name: &str) -> bool {
        self.calls_function_with_arity(schema, bare_name, None)
    }

    pub(crate) fn calls_function_with_arity(
        &self,
        schema: &str,
        bare_name: &str,
        arity_range: Option<(usize, Option<usize>)>,
    ) -> bool {
        let qual = format!(
            "{}.{}",
            schema.to_ascii_lowercase(),
            bare_name.to_ascii_lowercase()
        );
        let bare = bare_name.to_ascii_lowercase();
        match self {
            ExprIr::FunctionCall { name, args } => {
                let low = name.to_ascii_lowercase();
                if (low == bare || low == qual)
                    && arity_range.is_none_or(|(min_a, max_a)| {
                        args.len() >= min_a && max_a.is_none_or(|m| args.len() <= m)
                    })
                {
                    return true;
                }
                args.iter()
                    .any(|a| a.calls_function_with_arity(schema, bare_name, arity_range))
            }
            ExprIr::BinaryOp { left, right, .. } => {
                left.calls_function_with_arity(schema, bare_name, arity_range)
                    || right.calls_function_with_arity(schema, bare_name, arity_range)
            }
            ExprIr::UnaryOp { expr, .. } | ExprIr::Cast { expr, .. } => {
                expr.calls_function_with_arity(schema, bare_name, arity_range)
            }
            _ => false,
        }
    }

    /// Returns referenced unqualified columns when the expression conversion is
    /// complete. Callers must retain conservative evidence for `None`.
    pub(crate) fn known_referenced_columns_for_table(
        &self,
        table_name: Option<&str>,
    ) -> BTreeSet<String> {
        fn collect_known(
            expression: &ExprIr,
            table_name: Option<&str>,
            columns: &mut BTreeSet<String>,
        ) {
            match expression {
                ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => {}
                ExprIr::ColumnRef(column) => {
                    columns.insert(column.clone());
                }
                ExprIr::FunctionCall { name, args } if name == "<field>" => {
                    if let [ExprIr::ColumnRef(tbl), ExprIr::Literal(col)] = args.as_slice()
                        && table_name.is_none_or(|t| t == tbl)
                    {
                        columns.insert(col.clone());
                    } else if let Some(first) = args.first() {
                        collect_known(first, table_name, columns);
                    }
                }
                ExprIr::FunctionCall { args, .. } => {
                    for argument in args {
                        collect_known(argument, table_name, columns);
                    }
                }
                ExprIr::BinaryOp { left, right, .. } => {
                    collect_known(left, table_name, columns);
                    collect_known(right, table_name, columns);
                }
                ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => {
                    collect_known(expr, table_name, columns);
                }
            }
        }
        let mut columns = BTreeSet::new();
        collect_known(self, table_name, &mut columns);
        columns
    }

    /// Returns all unqualified column names referenced by the expression, or `None` if any part
    /// of the expression was converted to an opaque sentinel or omitted node.
    pub(crate) fn referenced_columns(&self) -> Option<BTreeSet<String>> {
        fn collect(expression: &ExprIr, columns: &mut BTreeSet<String>) -> Option<()> {
            match expression {
                ExprIr::Literal(_) => Some(()),
                ExprIr::ColumnRef(column) => {
                    columns.insert(column.clone());
                    Some(())
                }
                ExprIr::FunctionCall { name, args } if name == "<case>" && args.len() >= 2 => {
                    let last = args.len() - 1;
                    for (idx, argument) in args.iter().enumerate() {
                        if (idx == 0 || idx == last) && matches!(argument, ExprIr::Omitted) {
                            continue;
                        }
                        collect(argument, columns)?;
                    }
                    Some(())
                }
                ExprIr::FunctionCall { name, args } if name == "<field>" && args.len() == 2 => {
                    // Qualified column reference (`table.col` or `schema.table.col`):
                    // `args[0]` is a relation/schema qualifier, not a column.
                    match &args[1] {
                        ExprIr::Literal(column) => {
                            columns.insert(column.clone());
                            Some(())
                        }
                        other => collect(other, columns),
                    }
                }
                ExprIr::FunctionCall { name, args }
                    if name == "<composite_field>" && args.len() == 2 =>
                {
                    // Composite field selection (`(col).subfield`): `args[0]` is the
                    // column/expression and `args[1]` is the composite attribute name.
                    collect(&args[0], columns)
                }
                ExprIr::FunctionCall { args, .. } => args
                    .iter()
                    .try_for_each(|argument| collect(argument, columns)),
                ExprIr::BinaryOp { left, right, .. } => {
                    collect(left, columns)?;
                    collect(right, columns)
                }
                ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => collect(expr, columns),
                ExprIr::Sentinel(_) | ExprIr::Omitted => None,
            }
        }

        let mut columns = BTreeSet::new();
        collect(self, &mut columns)?;
        Some(columns)
    }

    /// Returns whether conversion lost part of the source expression. The
    /// expression visitor uses these sentinel literals for syntax it cannot
    /// represent yet; callers that need dependency proof must not treat an
    /// empty column list from such an expression as a proven constant.
    pub(crate) fn contains_opaque(&self) -> bool {
        const SENTINELS: &[&str] = &[
            "<array>",
            "<between>",
            "<between_symmetric>",
            "<not_between>",
            "<not_between_symmetric>",
            "<case>",
            "<cast_inner>",
            "<collation>",
            "<complex>",
            "<composite_field>",
            "<field>",
            "<fn>",
            "<index>",
            "<lhs>",
            "<op>",
            "<paren>",
            "<postfix>",
            "<prefix>",
            "<rhs>",
            "<slice>",
            "<type>",
        ];
        let is_sentinel = |value: &str| {
            SENTINELS.contains(&value)
                || value == "<isnull>"
                || value == "<notnull>"
                || value.starts_with("<postfix:")
        };
        match self {
            Self::Sentinel(_) => true,
            Self::Literal(_) | Self::ColumnRef(_) => false,
            Self::FunctionCall { name, args } => {
                is_sentinel(name) || args.iter().any(Self::contains_opaque)
            }
            Self::BinaryOp { left, op, right } => {
                is_sentinel(op) || left.contains_opaque() || right.contains_opaque()
            }
            Self::Cast { expr, target_type } => is_sentinel(target_type) || expr.contains_opaque(),
            Self::UnaryOp { op, expr } => {
                !matches!(op.as_str(), "+" | "-" | "NOT") || expr.contains_opaque()
            }
            Self::Omitted => true,
        }
    }

    /// Rewrites target-qualified `<field>(ColumnRef(target_alias), Literal(col))` nodes into
    /// `ColumnRef(col)` while keeping `<field>` nodes qualified by other range-table aliases intact.
    pub(crate) fn normalize_target_qualifier(&self, target_alias: &str) -> ExprIr {
        match self {
            Self::FunctionCall { name, args } if name == "<field>" => {
                if let [Self::ColumnRef(tbl), Self::Literal(col)] = args.as_slice()
                    && tbl == target_alias
                {
                    return Self::ColumnRef(col.clone());
                }
                if let [
                    Self::FunctionCall {
                        name: inner_name,
                        args: inner_args,
                    },
                    Self::Literal(col),
                ] = args.as_slice()
                    && inner_name == "<field>"
                    && let [Self::ColumnRef(_schema), Self::Literal(tbl)] = inner_args.as_slice()
                    && tbl == target_alias
                {
                    return Self::ColumnRef(col.clone());
                }
                Self::FunctionCall {
                    name: name.clone(),
                    args: args
                        .iter()
                        .map(|a| a.normalize_target_qualifier(target_alias))
                        .collect(),
                }
            }
            Self::FunctionCall { name, args } => Self::FunctionCall {
                name: name.clone(),
                args: args
                    .iter()
                    .map(|a| a.normalize_target_qualifier(target_alias))
                    .collect(),
            },
            Self::BinaryOp { left, op, right } => Self::BinaryOp {
                left: Box::new(left.normalize_target_qualifier(target_alias)),
                op: op.clone(),
                right: Box::new(right.normalize_target_qualifier(target_alias)),
            },
            Self::Cast { expr, target_type } => Self::Cast {
                expr: Box::new(expr.normalize_target_qualifier(target_alias)),
                target_type: target_type.clone(),
            },
            Self::UnaryOp { op, expr } => Self::UnaryOp {
                op: op.clone(),
                expr: Box::new(expr.normalize_target_qualifier(target_alias)),
            },
            other => other.clone(),
        }
    }

    /// Renames every occurrence of column `from` to `to` in place, returning `true` if any node changed.
    pub(crate) fn rename_column(&mut self, from: &str, to: &str) -> bool {
        match self {
            Self::ColumnRef(name) => {
                if name == from {
                    *name = to.to_string();
                    true
                } else {
                    false
                }
            }
            Self::FunctionCall { name, args } if name == "<field>" && args.len() == 2 => {
                if let Self::Literal(field_name) = &mut args[1]
                    && field_name == from
                {
                    *field_name = to.to_string();
                    true
                } else {
                    false
                }
            }
            Self::FunctionCall { name, args } if name == "<composite_field>" && args.len() == 2 => {
                args[0].rename_column(from, to)
            }
            Self::FunctionCall { args, .. } => {
                let mut changed = false;
                for arg in args {
                    changed |= arg.rename_column(from, to);
                }
                changed
            }
            Self::BinaryOp { left, right, .. } => {
                let l = left.rename_column(from, to);
                let r = right.rename_column(from, to);
                l || r
            }
            Self::Cast { expr, .. } | Self::UnaryOp { expr, .. } => expr.rename_column(from, to),
            Self::Literal(_) | Self::Sentinel(_) | Self::Omitted => false,
        }
    }

    /// Returns `true` when the expression calls a known PostgreSQL `VOLATILE` function (such as
    /// `random()`, `clock_timestamp()`, `nextval()`, or `gen_random_uuid()`) that forces a table rewrite
    /// when used as an `ADD COLUMN ... DEFAULT`.
    pub(crate) fn is_volatile(&self) -> bool {
        match self {
            ExprIr::FunctionCall { name, args } => {
                const VOLATILE: &[&str] = &[
                    "clock_timestamp",
                    "timeofday",
                    "random",
                    "setseed",
                    "txid_current",
                    "txid_current_if_assigned",
                    "txid_current_snapshot",
                    "txid_snapshot_xip",
                    "txid_snapshot_xmax",
                    "txid_snapshot_xmin",
                    "pg_current_snapshot",
                    "pg_conf_load_time",
                    "pg_postmaster_start_time",
                    "pg_notification_queue_usage",
                    "pg_trigger_depth",
                    "pg_my_temp_schema",
                    "pg_is_other_temp_schema",
                    "pg_listening_channels",
                    "pg_export_snapshot",
                    "pg_sleep",
                    "pg_sleep_for",
                    "pg_sleep_until",
                    "pg_try_advisory_lock",
                    "pg_advisory_lock",
                    "drandom",
                    "normal_rand",
                    "nextval",
                    "currval",
                    "lastval",
                    "setval",
                    "gen_random_uuid",
                    "uuidv4",
                    "uuidv7",
                    "uuid_generate_v1",
                    "uuid_generate_v1mc",
                    "uuid_generate_v4",
                ];

                // The lookup contains only VOLATILE functions; nested calls
                // are classified recursively below.
                let (schema_opt, bare) = match name.rsplit_once('.') {
                    Some((s, b)) => (Some(s.trim().trim_matches('"')), b.trim().trim_matches('"')),
                    None => (None, name.trim().trim_matches('"')),
                };
                let is_builtin_scope =
                    schema_opt.is_none_or(|s| s.eq_ignore_ascii_case("pg_catalog"));
                let normalized = bare.to_ascii_lowercase();
                let known_volatile = is_builtin_scope && VOLATILE.contains(&normalized.as_str());
                known_volatile || args.iter().any(ExprIr::is_volatile)
            }
            ExprIr::BinaryOp { left, right, .. } => left.is_volatile() || right.is_volatile(),
            ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => expr.is_volatile(),
            ExprIr::Sentinel(_) | ExprIr::Literal(_) | ExprIr::ColumnRef(_) | ExprIr::Omitted => {
                false
            }
        }
    }

    /// Returns `true` when this expression calls a built-in `VOLATILE` or `STABLE` function
    /// (which PostgreSQL forbids in index expressions, partial-index predicates, and generated columns).
    pub(crate) fn calls_non_immutable_builtin(&self) -> bool {
        if self.is_volatile() {
            return true;
        }
        match self {
            Self::ColumnRef(_) | Self::Literal(_) | Self::Sentinel(_) | Self::Omitted => false,
            Self::Cast { expr, .. } | Self::UnaryOp { expr, .. } => {
                expr.calls_non_immutable_builtin()
            }
            Self::BinaryOp { left, right, .. } => {
                left.calls_non_immutable_builtin() || right.calls_non_immutable_builtin()
            }
            Self::FunctionCall { name, args } => {
                let (schema_opt, raw_bare) = match name.rsplit_once('.') {
                    Some((s, b)) => (Some(s.trim().trim_matches('"')), b.trim()),
                    None => (None, name.trim()),
                };
                let unquoted_bare = raw_bare.trim_matches('"');
                let is_builtin_scope =
                    schema_opt.is_none_or(|s| s.eq_ignore_ascii_case("pg_catalog"));
                let is_sql_value_fn = schema_opt.is_none()
                    && matches!(
                        raw_bare.to_ascii_lowercase().as_str(),
                        "current_timestamp"
                            | "current_date"
                            | "current_time"
                            | "localtime"
                            | "localtimestamp"
                            | "current_user"
                            | "current_role"
                            | "session_user"
                            | "system_user"
                            | "user"
                            | "current_catalog"
                    );
                let is_pg_catalog_stable = is_builtin_scope
                    && (matches!(
                        unquoted_bare.to_ascii_lowercase().as_str(),
                        "now"
                            | "statement_timestamp"
                            | "transaction_timestamp"
                            | "current_setting"
                            | "current_schema"
                            | "current_schemas"
                            | "current_database"
                            | "inet_client_addr"
                            | "inet_client_port"
                            | "inet_server_addr"
                            | "inet_server_port"
                            | "version"
                            | "to_char"
                            | "to_date"
                            | "to_timestamp"
                            | "to_number"
                    ) || (unquoted_bare.eq_ignore_ascii_case("age") && args.len() == 1));
                (is_sql_value_fn || is_pg_catalog_stable)
                    || args.iter().any(Self::calls_non_immutable_builtin)
            }
        }
    }
}

#[cfg(test)]
mod field_rename_tests {
    use super::*;

    #[test]
    fn rename_column_rewrites_qualified_field_without_renaming_table_qualifier() {
        let mut expr = ExprIr::FunctionCall {
            name: "<field>".into(),
            args: vec![ExprIr::ColumnRef("id".into()), ExprIr::Literal("id".into())],
        };
        assert!(expr.rename_column("id", "user_id"));
        assert_eq!(
            expr,
            ExprIr::FunctionCall {
                name: "<field>".into(),
                args: vec![
                    ExprIr::ColumnRef("id".into()),
                    ExprIr::Literal("user_id".into()),
                ],
            }
        );
    }
}
