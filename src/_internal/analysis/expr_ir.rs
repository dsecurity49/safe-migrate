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
    /// Splits an optionally schema-qualified identifier while respecting double quotes and `""` escapes.
    pub(crate) fn split_qualified_ident(raw: &str) -> (Option<(String, bool)>, (String, bool)) {
        let trimmed = raw.trim();
        let mut in_quotes = false;
        let mut dot_pos = None;
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_quotes = !in_quotes;
            } else if bytes[i] == b'.' && !in_quotes {
                dot_pos = Some(i);
            }
            i += 1;
        }
        let unquote = |part: &str| -> (String, bool) {
            let t = part.trim();
            if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                (inner.replace("\"\"", "\""), true)
            } else {
                (t.to_string(), false)
            }
        };
        match dot_pos {
            Some(pos) => (Some(unquote(&trimmed[..pos])), unquote(&trimmed[pos + 1..])),
            None => (None, unquote(trimmed)),
        }
    }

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
                    let is_synthetic = trimmed.starts_with('<') && trimmed.ends_with('>');
                    if !trimmed.is_empty() && !is_synthetic {
                        let (schema_part, (bare_text, bare_quoted)) =
                            ExprIr::split_qualified_ident(trimmed);
                        let qname = crate::_internal::ast::identifiers::QualifiedName {
                            schema: schema_part
                                .map(|(s, q)| crate::_internal::ast::identifiers::Ident::new(s, q)),
                            name: crate::_internal::ast::identifiers::Ident::new(
                                bare_text,
                                bare_quoted,
                            ),
                        };
                        out.push(crate::_internal::analysis::facts::RoutineReferenceFact {
                            name: qname,
                            argument_types: args.is_empty().then(Vec::new),
                            arg_count: Some(args.len()),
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
                let (schema_part, (bare_part, _)) = Self::split_qualified_ident(name);
                let matches_name = match schema_part {
                    Some((s, _)) => {
                        format!(
                            "{}.{}",
                            s.to_ascii_lowercase(),
                            bare_part.to_ascii_lowercase()
                        ) == qual
                    }
                    None => bare_part.to_ascii_lowercase() == bare,
                };
                if matches_name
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
                ExprIr::FunctionCall { name, args } if name == "<field>" => match args.as_slice() {
                    [ExprIr::ColumnRef(tbl), ExprIr::Literal(col)] => {
                        if table_name.is_none_or(|t| t == tbl) {
                            columns.insert(col.clone());
                        }
                    }
                    [
                        ExprIr::FunctionCall {
                            name: inner_name,
                            args: inner_args,
                        },
                        ExprIr::Literal(col),
                    ] if inner_name == "<field>" => {
                        if let [ExprIr::ColumnRef(_schema), ExprIr::Literal(tbl)] =
                            inner_args.as_slice()
                        {
                            if table_name.is_none_or(|t| t == tbl) {
                                columns.insert(col.clone());
                            }
                        } else if let Some(first) = args.first() {
                            collect_known(first, table_name, columns);
                        }
                    }
                    _ => {
                        if let Some(first) = args.first() {
                            collect_known(first, table_name, columns);
                        }
                    }
                },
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
        // Lossless structured IR constructors (`<field>`, `<composite_field>`, `<case>`,
        // `<between*>` / `<not_between*>`, `<isnull>`, `<notnull>`) preserve all child
        // expressions and are excluded from this opaque-sentinel list.
        const SENTINELS: &[&str] = &[
            "<array>",
            "<cast_inner>",
            "<collation>",
            "<complex>",
            "<fn>",
            "<index>",
            "<lhs>",
            "<op>",
            "<paren>",
            "<postfix>",
            "<prefix>",
            "<rhs>",
            "<slice>",
            "<tuple>",
            "<type>",
        ];
        let is_sentinel =
            |value: &str| SENTINELS.contains(&value) || value.starts_with("<postfix:");
        match self {
            Self::Sentinel(_) => true,
            Self::Literal(_) | Self::ColumnRef(_) => false,
            Self::FunctionCall { name, args } if name == "<case>" && args.len() >= 2 => {
                let last = args.len() - 1;
                args.iter().enumerate().any(|(idx, arg)| {
                    if (idx == 0 || idx == last) && matches!(arg, Self::Omitted) {
                        false
                    } else {
                        arg.contains_opaque()
                    }
                })
            }
            Self::FunctionCall { name, args }
                if matches!(name.as_str(), "<isnull>" | "<notnull>") && args.is_empty() =>
            {
                true
            }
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn rename_column(&mut self, from: &str, to: &str) -> bool {
        self.rename_column_for_table(None, from, to)
    }

    /// Renames column `from` to `to` in place, restricting qualified `<field>` rewrites to `table`
    /// when a target table qualifier is provided.
    pub(crate) fn rename_column_for_table(
        &mut self,
        table: Option<&str>,
        from: &str,
        to: &str,
    ) -> bool {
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
                let qualifier_matches = match &args[0] {
                    Self::ColumnRef(tbl) => table.is_none_or(|t| t == tbl),
                    Self::FunctionCall {
                        name: inner_name,
                        args: inner_args,
                    } if inner_name == "<field>" => matches!(
                        inner_args.as_slice(),
                        [Self::ColumnRef(_schema), Self::Literal(tbl)]
                            if table.is_none_or(|t| t == tbl)
                    ),
                    _ => false,
                };
                if qualifier_matches
                    && let Self::Literal(field_name) = &mut args[1]
                    && field_name == from
                {
                    *field_name = to.to_string();
                    true
                } else {
                    false
                }
            }
            Self::FunctionCall { name, args } if name == "<composite_field>" && args.len() == 2 => {
                args[0].rename_column_for_table(table, from, to)
            }
            Self::FunctionCall { args, .. } => {
                let mut changed = false;
                for arg in args {
                    changed |= arg.rename_column_for_table(table, from, to);
                }
                changed
            }
            Self::BinaryOp { left, right, .. } => {
                let l = left.rename_column_for_table(table, from, to);
                let r = right.rename_column_for_table(table, from, to);
                l || r
            }
            Self::Cast { expr, .. } | Self::UnaryOp { expr, .. } => {
                expr.rename_column_for_table(table, from, to)
            }
            Self::Literal(_) | Self::Sentinel(_) | Self::Omitted => false,
        }
    }

    fn is_volatile_fn_name(name: &str) -> bool {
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
            "pg_current_xact_id",
            "pg_try_advisory_lock",
            "pg_try_advisory_lock_shared",
            "pg_advisory_lock",
            "pg_advisory_lock_shared",
            "pg_advisory_xact_lock",
            "pg_advisory_xact_lock_shared",
            "pg_try_advisory_xact_lock",
            "pg_try_advisory_xact_lock_shared",
            "pg_advisory_unlock",
            "pg_advisory_unlock_shared",
            "pg_advisory_unlock_all",
            "gen_random_bytes",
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

        let (schema_opt, (bare, bare_quoted)) = Self::split_qualified_ident(name);
        let is_builtin_scope = schema_opt.as_ref().is_none_or(|(s, q)| {
            if *q {
                s == "pg_catalog"
            } else {
                s.eq_ignore_ascii_case("pg_catalog")
            }
        });
        let canonical = if bare_quoted {
            bare
        } else {
            bare.to_ascii_lowercase()
        };
        is_builtin_scope && VOLATILE.contains(&canonical.as_str())
    }

    fn is_stable_builtin_fn(name: &str, arg_count: usize) -> bool {
        let (schema_opt, (bare, bare_quoted)) = Self::split_qualified_ident(name);
        let is_builtin_scope = schema_opt.as_ref().is_none_or(|(s, q)| {
            if *q {
                s == "pg_catalog"
            } else {
                s.eq_ignore_ascii_case("pg_catalog")
            }
        });
        let normalized = if bare_quoted {
            bare
        } else {
            bare.to_ascii_lowercase()
        };
        let is_sql_value_fn = schema_opt.is_none()
            && !bare_quoted
            && matches!(
                normalized.as_str(),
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
                normalized.as_str(),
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
                    | "pg_current_xact_id_if_assigned"
                    | "to_char"
                    | "to_date"
                    | "to_number"
            ) || (normalized == "age" && arg_count == 1)
                || (normalized == "to_timestamp" && arg_count != 1));
        is_sql_value_fn || is_pg_catalog_stable
    }

    /// Returns `true` when the expression calls a known PostgreSQL `VOLATILE` function (such as
    /// `random()`, `clock_timestamp()`, `nextval()`, or `gen_random_uuid()`) that forces a table rewrite
    /// when used as an `ADD COLUMN ... DEFAULT`.
    pub(crate) fn is_volatile(&self) -> bool {
        match self {
            ExprIr::FunctionCall { name, args } => {
                Self::is_volatile_fn_name(name) || args.iter().any(ExprIr::is_volatile)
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
        match self {
            Self::ColumnRef(_) | Self::Literal(_) | Self::Sentinel(_) | Self::Omitted => false,
            Self::Cast { expr, .. } | Self::UnaryOp { expr, .. } => {
                expr.calls_non_immutable_builtin()
            }
            Self::BinaryOp { left, right, .. } => {
                left.calls_non_immutable_builtin() || right.calls_non_immutable_builtin()
            }
            Self::FunctionCall { name, args } => {
                Self::is_volatile_fn_name(name)
                    || Self::is_stable_builtin_fn(name, args.len())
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

    #[test]
    fn extract_routine_refs_handles_quoted_dots_and_skips_sentinels() {
        let expr = ExprIr::FunctionCall {
            name: "<tuple>".into(),
            args: vec![
                ExprIr::FunctionCall {
                    name: "\"my.schema\".\"my.fn\"".into(),
                    args: vec![ExprIr::Literal("1".into())],
                },
                ExprIr::FunctionCall {
                    name: "\"weird\"\"fn\"".into(),
                    args: vec![],
                },
            ],
        };
        assert!(expr.contains_opaque());
        let refs = expr.extract_routine_refs();
        assert_eq!(refs.len(), 2);
        assert_eq!(
            refs[0].name.schema.as_ref().map(|i| i.text.as_str()),
            Some("my.schema")
        );
        assert_eq!(refs[0].name.name.text.as_str(), "my.fn");
        assert_eq!(refs[1].name.schema, None);
        assert_eq!(refs[1].name.name.text.as_str(), "weird\"fn");
        assert!(expr.calls_function_with_arity("my.schema", "my.fn", Some((1, Some(1))),));
    }

    #[test]
    fn known_referenced_columns_extracts_three_part_field_and_respects_table_qualifier() {
        let mut expr = ExprIr::FunctionCall {
            name: "<field>".into(),
            args: vec![
                ExprIr::FunctionCall {
                    name: "<field>".into(),
                    args: vec![
                        ExprIr::ColumnRef("public".into()),
                        ExprIr::Literal("orders".into()),
                    ],
                },
                ExprIr::Literal("amount".into()),
            ],
        };
        assert_eq!(
            expr.known_referenced_columns_for_table(Some("orders")),
            std::collections::BTreeSet::from(["amount".to_string()])
        );
        assert!(
            expr.known_referenced_columns_for_table(Some("users"))
                .is_empty()
        );

        // Table-qualified rename skips mismatched table and renames matching table.
        assert!(!expr.rename_column_for_table(Some("users"), "amount", "total"));
        assert!(expr.rename_column_for_table(Some("orders"), "amount", "total"));
        assert_eq!(
            expr.known_referenced_columns_for_table(Some("orders")),
            std::collections::BTreeSet::from(["total".to_string()])
        );
    }

    #[test]
    fn builtin_volatility_distinguishes_to_timestamp_arity_and_pg_xact_ids() {
        let one_arg_ts = ExprIr::FunctionCall {
            name: "to_timestamp".into(),
            args: vec![ExprIr::Literal("1700000000".into())],
        };
        assert!(!one_arg_ts.calls_non_immutable_builtin());

        let two_arg_ts = ExprIr::FunctionCall {
            name: "to_timestamp".into(),
            args: vec![
                ExprIr::Literal("2026-01-01".into()),
                ExprIr::Literal("YYYY-MM-DD".into()),
            ],
        };
        assert!(two_arg_ts.calls_non_immutable_builtin());

        for name in [
            "pg_current_xact_id",
            "pg_current_xact_id_if_assigned",
            "pg_advisory_xact_lock",
            "gen_random_bytes",
        ] {
            let call = ExprIr::FunctionCall {
                name: name.into(),
                args: vec![],
            };
            assert!(
                call.calls_non_immutable_builtin(),
                "{name} must be non-immutable"
            );
        }
    }

    #[test]
    fn quoted_dot_function_names_preserve_volatility_and_immutability_boundaries() {
        let quoted_dot = ExprIr::FunctionCall {
            name: r#""pg_catalog.random""#.into(),
            args: vec![],
        };
        assert!(!quoted_dot.is_volatile());
        assert!(!quoted_dot.calls_non_immutable_builtin());

        let qualified_quoted = ExprIr::FunctionCall {
            name: r#""pg_catalog"."random""#.into(),
            args: vec![],
        };
        assert!(qualified_quoted.is_volatile());
        assert!(qualified_quoted.calls_non_immutable_builtin());

        let quoted_sql_value = ExprIr::FunctionCall {
            name: r#""current_user""#.into(),
            args: vec![],
        };
        assert!(!quoted_sql_value.calls_non_immutable_builtin());

        let unquoted_sql_value = ExprIr::FunctionCall {
            name: "current_user".into(),
            args: vec![],
        };
        assert!(unquoted_sql_value.calls_non_immutable_builtin());
    }

    #[test]
    fn contains_opaque_treats_lossless_structured_nodes_as_non_opaque() {
        let field = ExprIr::FunctionCall {
            name: "<field>".into(),
            args: vec![ExprIr::ColumnRef("t".into()), ExprIr::Literal("col".into())],
        };
        assert!(!field.contains_opaque());

        let composite = ExprIr::FunctionCall {
            name: "<composite_field>".into(),
            args: vec![ExprIr::ColumnRef("c".into()), ExprIr::Literal("sub".into())],
        };
        assert!(!composite.contains_opaque());

        let searched_case = ExprIr::FunctionCall {
            name: "<case>".into(),
            args: vec![
                ExprIr::Omitted,
                ExprIr::ColumnRef("flag".into()),
                ExprIr::Literal("1".into()),
                ExprIr::Omitted,
            ],
        };
        assert!(!searched_case.contains_opaque());

        let opaque_case = ExprIr::FunctionCall {
            name: "<case>".into(),
            args: vec![
                ExprIr::Omitted,
                ExprIr::Sentinel("<complex>".into()),
                ExprIr::Literal("1".into()),
                ExprIr::Omitted,
            ],
        };
        assert!(opaque_case.contains_opaque());

        for name in [
            "<between>",
            "<between_symmetric>",
            "<not_between>",
            "<not_between_symmetric>",
            "<isnull>",
            "<notnull>",
        ] {
            let expr = ExprIr::FunctionCall {
                name: name.into(),
                args: vec![ExprIr::ColumnRef("x".into())],
            };
            assert!(!expr.contains_opaque(), "{name} should be lossless");
        }
    }
}
