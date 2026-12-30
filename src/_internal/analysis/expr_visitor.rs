//! SQL expression parser and AST-to-[`ExprIr`] converter.
//!
//! Converts `squawk_syntax` expression nodes and deparsed catalog expression strings (`pg_get_expr`)
//! into [`ExprIr`] trees, and rewrites column references inside stored expressions when columns are renamed.

use crate::_internal::analysis::expr_ir::ExprIr;
use squawk_syntax::ast::{AstNode, Expr};

/// Converts parsed SQL expressions into [`ExprIr`] and rewrites column names in deparsed SQL strings.
pub(crate) struct ExprVisitor;

impl ExprVisitor {
    /// Rewrite column references in a partition key clause by parsing it as
    /// the key list of a synthetic `CREATE TABLE`, then renaming only columns.
    pub(crate) fn rename_partition_key_source(
        source: &str,
        table: &str,
        from: &str,
        to: &str,
    ) -> Option<String> {
        use squawk_syntax::ast::{SourceFile, Stmt};
        let prefix = "CREATE TABLE __partition_key () ";
        let parsed = SourceFile::parse(&format!("{prefix}{source}"));
        if !parsed.errors().is_empty() || parsed.tree().stmts().count() != 1 {
            return None;
        }
        let partition = match parsed.tree().stmts().next() {
            Some(Stmt::CreateTable(create_table)) => create_table.partition_by(),
            _ => return None,
        }?;
        let mut replacements = Vec::new();
        for item in partition.partition_item_list()?.partition_items() {
            let expr = item.expr()?;
            let range = expr.syntax().text_range();
            let replacement =
                Self::rename_column_source(&expr.syntax().text().to_string(), table, from, to)?;
            replacements.push((
                usize::from(range.start()).checked_sub(prefix.len())?,
                usize::from(range.end()).checked_sub(prefix.len())?,
                replacement,
            ));
        }
        let mut result = source.to_string();
        for (start, end, replacement) in replacements.into_iter().rev() {
            result.replace_range(start..end, &replacement);
        }
        Some(result)
    }

    /// Rename unqualified or table-qualified column references in a deparsed
    /// expression, leaving function callee names unchanged.
    pub(crate) fn rename_column_source(
        source: &str,
        table: &str,
        from: &str,
        to: &str,
    ) -> Option<String> {
        use squawk_syntax::ast::{CallExpr, FieldExpr, NameRef, SourceFile};
        let prefix = "SELECT ";
        let parsed = SourceFile::parse(&format!("{prefix}{source}"));
        if !parsed.errors().is_empty() || parsed.tree().stmts().count() != 1 {
            return None;
        }
        let mut ranges = Vec::new();
        // A statistics expression list is valid SELECT target syntax too, so
        // scan every target rather than assuming a single expression.
        for name in parsed
            .tree()
            .syntax()
            .descendants()
            .filter_map(NameRef::cast)
        {
            if crate::_internal::ast::visitor::AstVisitor::resolve_name_ref(&name) != from {
                continue;
            }
            // A qualified callee contains NameRefs too, but none refer to columns.
            if name
                .syntax()
                .ancestors()
                .filter_map(CallExpr::cast)
                .any(|call| {
                    call.expr().is_some_and(|callee| {
                        callee
                            .syntax()
                            .text_range()
                            .contains_range(name.syntax().text_range())
                    })
                })
            {
                continue;
            }
            if let Some(parent) = name.syntax().parent()
                && let Some(field) = FieldExpr::cast(parent)
            {
                let qualified_table = match field.base() {
                    Some(Expr::NameRef(base)) => {
                        crate::_internal::ast::visitor::AstVisitor::resolve_name_ref(&base) == table
                    }
                    Some(Expr::FieldExpr(inner)) => inner.field().is_some_and(|tbl| {
                        crate::_internal::ast::visitor::AstVisitor::resolve_name_ref(&tbl) == table
                    }),
                    _ => false,
                };
                let is_field = field
                    .field()
                    .is_some_and(|field| field.syntax() == name.syntax());
                let is_outer_field_base = field
                    .syntax()
                    .parent()
                    .and_then(FieldExpr::cast)
                    .is_some_and(|outer| {
                        outer.base().is_some_and(|b| b.syntax() == field.syntax())
                    });
                // Skip schema/table segments inside `schema.table.col`, while still allowing
                // column segments of composite accesses (`table.col.field` / `schema.table.col.field`).
                if is_outer_field_base && !(is_field && qualified_table) {
                    continue;
                }
                if (is_field && !qualified_table) || (!is_field && qualified_table) {
                    continue;
                }
            }
            let range = name.syntax().text_range();
            ranges.push((
                usize::from(range.start()).checked_sub(prefix.len())?,
                usize::from(range.end()).checked_sub(prefix.len())?,
            ));
        }
        // Preserve the normal PostgreSQL deparse for ordinary identifiers, but
        // quote names whose spelling cannot safely be parsed unquoted.
        let replacement = if Self::can_render_unquoted_identifier(to) {
            to.to_string()
        } else {
            squawk_syntax::quote::quote_ident_always(to)
        };
        let mut result = source.to_string();
        ranges.sort_unstable();
        for (start, end) in ranges.into_iter().rev() {
            result.replace_range(start..end, &replacement);
        }
        Some(result)
    }

    /// Parse one deparsed SQL expression into the same IR used for statements.
    ///
    /// The catalog's `pg_get_expr` output is not promised to round-trip, so
    /// callers must keep the result distinct from a statement-parsed
    /// expression. `None` means the text did not parse into a complete IR.
    pub(crate) fn parse_expression(source: &str) -> Option<ExprIr> {
        let mut expressions = Self::parse_expression_list(source)?;
        if expressions.len() != 1 {
            return None;
        }
        expressions.pop()
    }

    pub(crate) fn parse_expression_preserving_partials(source: &str) -> Option<ExprIr> {
        let mut expressions = Self::parse_expression_list_inner(source, false)?;
        if expressions.len() != 1 {
            return None;
        }
        expressions.pop()
    }

    pub(crate) fn parse_expression_list_preserving_partials(source: &str) -> Option<Vec<ExprIr>> {
        Self::parse_expression_list_inner(source, false)
    }

    /// Parse a comma-separated `pg_get_expr` expression list.
    ///
    /// `SELECT` accepts the same target-list syntax the catalog deparses, and
    /// parsing the whole list avoids splitting on commas inside calls or
    /// literals.
    pub(crate) fn parse_expression_list(source: &str) -> Option<Vec<ExprIr>> {
        Self::parse_expression_list_inner(source, true)
    }

    /// Parses `source` as the target list of a synthetic `SELECT` statement and converts each
    /// target expression into [`ExprIr`], optionally rejecting expressions with opaque sentinels.
    fn parse_expression_list_inner(source: &str, reject_opaque: bool) -> Option<Vec<ExprIr>> {
        use squawk_syntax::ast::{SourceFile, Stmt};
        let parsed = SourceFile::parse(&format!("SELECT {source}"));
        if !parsed.errors().is_empty() {
            return None;
        }
        let mut statements = parsed.tree().stmts();
        let Some(Stmt::Select(select)) = statements.next() else {
            return None;
        };
        if statements.next().is_some()
            || select.from_clause().is_some()
            || select.where_clause().is_some()
            || select.group_by_clause().is_some()
            || select.having_clause().is_some()
            || select.window_clause().is_some()
            || select.with_clause().is_some()
            || select.filter_clause().is_some()
            || select.tail_clauses().next().is_some()
        {
            return None;
        }
        let select_clause = select.select_clause()?;
        if select_clause.select_quantifier().is_some() || select_clause.perform_token().is_some() {
            return None;
        }
        let targets = select_clause.target_list()?;
        let mut expressions = Vec::new();
        for target in targets.targets() {
            if target.as_name().is_some() || target.star_token().is_some() {
                return None;
            }
            let ir = Self::convert(target.expr()?);
            if reject_opaque && ir.contains_opaque() {
                return None;
            }
            expressions.push(ir);
        }
        if expressions.is_empty() {
            return None;
        }
        Some(expressions)
    }

    fn can_render_unquoted_identifier(identifier: &str) -> bool {
        use squawk_syntax::ast::{NameRef, SourceFile, Stmt};

        let mut chars = identifier.chars();
        if !matches!(chars.next(), Some('a'..='z' | '_'))
            || !chars.all(|character| matches!(character, 'a'..='z' | '0'..='9' | '_' | '$'))
        {
            return false;
        }
        let parsed = SourceFile::parse(&format!("SELECT {identifier}"));
        parsed.errors().is_empty()
            && parsed.tree().stmts().count() == 1
            && match parsed.tree().stmts().next() {
                Some(Stmt::Select(select)) => select
                    .select_clause()
                    .and_then(|clause| clause.target_list())
                    .and_then(|list| list.targets().next())
                    .and_then(|target| target.expr())
                    .and_then(|expr| NameRef::cast(expr.syntax().clone()))
                    .is_some_and(|name| name.text() == identifier && !name.is_quoted()),
                _ => false,
            }
    }

    /// Converts a `squawk_syntax` [`Expr`] node into an [`ExprIr`], using sentinel placeholders
    /// for syntax shapes not yet modeled in detail.
    pub(crate) fn convert(expr: Expr) -> ExprIr {
        match expr {
            Expr::Literal(lit) => Self::convert_literal(lit),
            Expr::NameRef(nr) => Self::convert_name_ref(nr),
            Expr::CallExpr(ce) => Self::convert_call_expr(ce),
            Expr::BinExpr(be) => Self::convert_bin_expr(be),
            Expr::CastExpr(ce) => Self::convert_cast_expr(ce),
            Expr::PrefixExpr(pe) => {
                use squawk_syntax::ast::PrefixOp;
                let op = match pe.op() {
                    Some(PrefixOp::Minus(_)) => "-".into(),
                    Some(PrefixOp::Plus(_)) => "+".into(),
                    Some(PrefixOp::Not(_)) => "NOT".into(),
                    Some(PrefixOp::CustomOp(op)) => op.operator_text().into_owned(),
                    Some(PrefixOp::OperatorCall(op)) => op.syntax().text().to_string(),
                    None => return ExprIr::Sentinel("<prefix>".into()),
                };
                ExprIr::UnaryOp {
                    op,
                    expr: Box::new(pe.expr().map(Self::convert).unwrap_or(ExprIr::Omitted)),
                }
            }
            Expr::ParenExpr(pe) => pe
                .expr()
                .map(Self::convert)
                .unwrap_or(ExprIr::Sentinel("<paren>".into())),
            Expr::CaseExpr(ce) => Self::convert_case_expr(ce),
            Expr::ArrayExpr(ae) => Self::convert_array_expr(ae),
            Expr::TupleExpr(te) => ExprIr::FunctionCall {
                name: "<tuple>".into(),
                args: te.exprs().map(Self::convert).collect(),
            },
            Expr::BetweenExpr(be) => Self::convert_between_expr(be),
            Expr::IndexExpr(ie) => Self::convert_index_expr(ie),
            Expr::SliceExpr(se) => Self::convert_slice_expr(se),
            Expr::FieldExpr(fe) => Self::convert_field_expr(fe),
            Expr::PostfixExpr(pe) => Self::convert_postfix_expr(pe),
            Expr::Collate(ce) => {
                let left = ce
                    .expr()
                    .map(Self::convert)
                    .unwrap_or(ExprIr::Sentinel("<lhs>".into()));
                let right = ce
                    .collation_ref()
                    .map(|c| c.syntax().text().to_string())
                    .unwrap_or_else(|| "<collation>".into());
                ExprIr::BinaryOp {
                    left: Box::new(left),
                    op: "COLLATE".to_string(),
                    right: Box::new(ExprIr::Literal(right)),
                }
            }
        }
    }

    fn convert_literal(lit: squawk_syntax::ast::Literal) -> ExprIr {
        ExprIr::Literal(lit.syntax().text().to_string())
    }

    fn convert_name_ref(nr: squawk_syntax::ast::NameRef) -> ExprIr {
        let name = crate::_internal::ast::visitor::AstVisitor::resolve_name_ref(&nr);
        if !nr.is_quoted() && nr.sql_value_function().is_some() {
            return ExprIr::FunctionCall {
                name: name.to_ascii_lowercase(),
                args: Vec::new(),
            };
        }
        ExprIr::ColumnRef(name)
    }

    fn convert_call_expr(ce: squawk_syntax::ast::CallExpr) -> ExprIr {
        let name = ce
            .expr()
            .map(|e| match e {
                Expr::NameRef(nr)
                    if nr.is_quoted()
                        && matches!(
                            nr.text().to_ascii_lowercase().as_str(),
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
                        ) =>
                {
                    nr.syntax().text().to_string()
                }
                Expr::NameRef(nr) => nr.text().to_string(),
                other => other.syntax().text().to_string(),
            })
            .unwrap_or_else(|| "<fn>".into());

        let args = ce
            .arg_list()
            .map(|al| {
                al.args()
                    .map(|arg| match arg.func_arg_expr() {
                        Some(squawk_syntax::ast::FuncArgExpr::Expr(e)) => Self::convert(e),
                        Some(squawk_syntax::ast::FuncArgExpr::NamedArg(na)) => na
                            .expr()
                            .map(Self::convert)
                            .unwrap_or_else(|| ExprIr::Sentinel("<named_arg>".into())),
                        None => ExprIr::Sentinel("<named_arg>".into()),
                    })
                    .collect()
            })
            .unwrap_or_default();

        ExprIr::FunctionCall { name, args }
    }

    /// Converts a binary operator expression (`+`, `=`, `AND`, `IS DISTINCT FROM`, `::`, etc.) into [`ExprIr::BinaryOp`].
    fn convert_bin_expr(be: squawk_syntax::ast::BinExpr) -> ExprIr {
        let left = be
            .lhs()
            .map(Self::convert)
            .unwrap_or(ExprIr::Sentinel("<lhs>".into()));
        let right = be
            .rhs()
            .map(Self::convert)
            .unwrap_or(ExprIr::Sentinel("<rhs>".into()));

        use squawk_syntax::ast::BinOp;
        let norm_kw = |raw: &str| -> String {
            raw.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_uppercase()
        };
        let op = be
            .op()
            .map(|o| match o {
                BinOp::And(t) => t.text().to_ascii_uppercase(),
                BinOp::Caret(t) => t.text().to_string(),
                BinOp::ColonEq(t) => t.text().to_string(),
                BinOp::Eq(t) => t.text().to_string(),
                BinOp::FatArrow(t) => t.text().to_string(),
                BinOp::Gteq(t) => t.text().to_string(),
                BinOp::Ilike(t) => t.text().to_ascii_uppercase(),
                BinOp::In(t) => t.text().to_ascii_uppercase(),
                BinOp::Is(t) => t.text().to_ascii_uppercase(),
                BinOp::LAngle(t) => t.text().to_string(),
                BinOp::Like(t) => t.text().to_ascii_uppercase(),
                BinOp::Lteq(t) => t.text().to_string(),
                BinOp::Minus(t) => t.text().to_string(),
                BinOp::Neq(t) => t.text().to_string(),
                BinOp::Neqb(t) => t.text().to_string(),
                BinOp::Or(t) => t.text().to_ascii_uppercase(),
                BinOp::Overlaps(t) => t.text().to_ascii_uppercase(),
                BinOp::Percent(t) => t.text().to_string(),
                BinOp::Plus(t) => t.text().to_string(),
                BinOp::RAngle(t) => t.text().to_string(),
                BinOp::Slash(t) => t.text().to_string(),
                BinOp::Star(t) => t.text().to_string(),
                BinOp::AtTimeZone(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::ColonColon(n) => n.syntax().text().to_string(),
                BinOp::CustomOp(n) => n.operator_text().into_owned(),
                BinOp::IsDistinctFrom(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::IsNot(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::IsNotDistinctFrom(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::NotIlike(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::NotIn(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::NotLike(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::NotSimilarTo(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::OperatorCall(n) => n.syntax().text().to_string(),
                BinOp::SimilarTo(n) => norm_kw(&n.syntax().text().to_string()),
                BinOp::Escape(t) => t.text().to_ascii_uppercase(),
            })
            .unwrap_or_else(|| "<op>".into());

        ExprIr::BinaryOp {
            left: Box::new(left),
            op,
            right: Box::new(right),
        }
    }

    fn convert_cast_expr(ce: squawk_syntax::ast::CastExpr) -> ExprIr {
        let inner = ce
            .expr()
            .map(Self::convert)
            .unwrap_or(ExprIr::Sentinel("<cast_inner>".into()));
        let target_type = ce
            .ty()
            .map(|t| t.syntax().text().to_string())
            .unwrap_or_else(|| "<type>".into());
        ExprIr::Cast {
            expr: Box::new(inner),
            target_type,
        }
    }

    fn convert_case_expr(ce: squawk_syntax::ast::CaseExpr) -> ExprIr {
        let mut branches: Vec<ExprIr> = Vec::new();

        branches.push(ce.expr().map(Self::convert).unwrap_or(ExprIr::Omitted));

        if let Some(wcl) = ce.when_clause_list() {
            for when in wcl.when_clauses() {
                branches.push(
                    when.condition()
                        .map(Self::convert)
                        .unwrap_or(ExprIr::Omitted),
                );
                branches.push(when.then().map(Self::convert).unwrap_or(ExprIr::Omitted));
            }
        }

        branches.push(
            ce.else_clause()
                .and_then(|ec| ec.expr())
                .map(Self::convert)
                .unwrap_or(ExprIr::Omitted),
        );

        ExprIr::FunctionCall {
            name: "<case>".into(),
            args: branches,
        }
    }

    fn convert_array_expr(ae: squawk_syntax::ast::ArrayExpr) -> ExprIr {
        let elements: Vec<ExprIr> = ae.exprs().map(Self::convert).collect();
        ExprIr::FunctionCall {
            name: "<array>".into(),
            args: elements,
        }
    }

    fn convert_between_expr(be: squawk_syntax::ast::BetweenExpr) -> ExprIr {
        let is_not = be.not_token().is_some();
        let is_sym = matches!(
            be.between_symmetry(),
            Some(squawk_syntax::ast::BetweenSymmetry::Symmetric(_))
        );
        let args = vec![
            be.target().map(Self::convert).unwrap_or(ExprIr::Omitted),
            be.start().map(Self::convert).unwrap_or(ExprIr::Omitted),
            be.end().map(Self::convert).unwrap_or(ExprIr::Omitted),
        ];
        let name = match (is_not, is_sym) {
            (false, false) => "<between>",
            (false, true) => "<between_symmetric>",
            (true, false) => "<not_between>",
            (true, true) => "<not_between_symmetric>",
        };
        ExprIr::FunctionCall {
            name: name.into(),
            args,
        }
    }

    fn convert_index_expr(ie: squawk_syntax::ast::IndexExpr) -> ExprIr {
        let args = vec![
            ie.base().map(Self::convert).unwrap_or(ExprIr::Omitted),
            ie.index().map(Self::convert).unwrap_or(ExprIr::Omitted),
        ];
        ExprIr::FunctionCall {
            name: "<index>".into(),
            args,
        }
    }

    fn convert_slice_expr(se: squawk_syntax::ast::SliceExpr) -> ExprIr {
        let args = vec![
            se.base().map(Self::convert).unwrap_or(ExprIr::Omitted),
            se.start().map(Self::convert).unwrap_or(ExprIr::Omitted),
            se.end().map(Self::convert).unwrap_or(ExprIr::Omitted),
        ];
        ExprIr::FunctionCall {
            name: "<slice>".into(),
            args,
        }
    }

    fn is_qualified_column_base(expr: &squawk_syntax::ast::Expr) -> bool {
        match expr {
            squawk_syntax::ast::Expr::NameRef(_) => true,
            squawk_syntax::ast::Expr::FieldExpr(inner) => inner
                .base()
                .is_some_and(|base| Self::is_qualified_column_base(&base)),
            _ => false,
        }
    }

    fn convert_field_expr(fe: squawk_syntax::ast::FieldExpr) -> ExprIr {
        let base_expr = fe.base();
        let is_qualified_col = base_expr
            .as_ref()
            .is_some_and(Self::is_qualified_column_base);
        let args = vec![
            base_expr.map(Self::convert).unwrap_or(ExprIr::Omitted),
            fe.field()
                .map(|f| {
                    ExprIr::Literal(
                        crate::_internal::ast::visitor::AstVisitor::resolve_name_ref(&f),
                    )
                })
                .unwrap_or(ExprIr::Omitted),
        ];
        ExprIr::FunctionCall {
            name: if is_qualified_col {
                "<field>"
            } else {
                "<composite_field>"
            }
            .into(),
            args,
        }
    }

    fn convert_postfix_expr(pe: squawk_syntax::ast::PostfixExpr) -> ExprIr {
        use squawk_syntax::ast::PostfixOp;
        let name = match pe.op() {
            Some(PostfixOp::IsNull(_)) => "<isnull>".to_string(),
            Some(PostfixOp::NotNull(_)) => "<notnull>".to_string(),
            Some(other) => {
                let text = other.syntax_element().to_string();
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    "<postfix>".to_string()
                } else {
                    format!("<postfix:{}>", trimmed.to_ascii_lowercase())
                }
            }
            None => "<postfix>".to_string(),
        };
        let args = pe.expr().map(Self::convert).into_iter().collect();
        ExprIr::FunctionCall { name, args }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_catalog_predicate_into_the_statement_ir() {
        assert_eq!(
            ExprVisitor::parse_expression("(note IS NOT NULL)"),
            Some(ExprIr::BinaryOp {
                left: Box::new(ExprIr::ColumnRef("note".into())),
                op: "IS NOT".into(),
                right: Box::new(ExprIr::Literal("NULL".into())),
            })
        );
    }

    #[test]
    fn parses_a_catalog_expression_list() {
        assert_eq!(
            ExprVisitor::parse_expression_list("lower(note), (score + 1)"),
            Some(vec![
                ExprIr::FunctionCall {
                    name: "lower".into(),
                    args: vec![ExprIr::ColumnRef("note".into())],
                },
                ExprIr::BinaryOp {
                    left: Box::new(ExprIr::ColumnRef("score".into())),
                    op: "+".into(),
                    right: Box::new(ExprIr::Literal("1".into())),
                },
            ])
        );
    }

    #[test]
    fn rejects_incomplete_or_non_expression_sources() {
        assert_eq!(ExprVisitor::parse_expression("note IS"), None);
        assert_eq!(ExprVisitor::parse_expression("1, 2"), None);
        assert_eq!(ExprVisitor::parse_expression("1 FROM items"), None);
        assert_eq!(ExprVisitor::parse_expression_list(""), None);
    }

    #[test]
    fn handles_between_symmetric_postfix_null_and_sql_value_functions() {
        assert_eq!(
            ExprVisitor::parse_expression_preserving_partials("x BETWEEN SYMMETRIC 10 AND 1"),
            Some(ExprIr::FunctionCall {
                name: "<between_symmetric>".into(),
                args: vec![
                    ExprIr::ColumnRef("x".into()),
                    ExprIr::Literal("10".into()),
                    ExprIr::Literal("1".into()),
                ],
            })
        );
        assert_eq!(
            ExprVisitor::parse_expression_preserving_partials("x NOT BETWEEN SYMMETRIC 10 AND 1"),
            Some(ExprIr::FunctionCall {
                name: "<not_between_symmetric>".into(),
                args: vec![
                    ExprIr::ColumnRef("x".into()),
                    ExprIr::Literal("10".into()),
                    ExprIr::Literal("1".into()),
                ],
            })
        );
        assert_eq!(
            ExprVisitor::parse_expression_preserving_partials("x ISNULL"),
            Some(ExprIr::FunctionCall {
                name: "<isnull>".into(),
                args: vec![ExprIr::ColumnRef("x".into())],
            })
        );
        assert_eq!(
            ExprVisitor::parse_expression_preserving_partials("x NOTNULL"),
            Some(ExprIr::FunctionCall {
                name: "<notnull>".into(),
                args: vec![ExprIr::ColumnRef("x".into())],
            })
        );
        assert_eq!(
            ExprVisitor::parse_expression("SYSTEM_USER"),
            Some(ExprIr::FunctionCall {
                name: "system_user".into(),
                args: vec![],
            })
        );
        assert_eq!(
            ExprVisitor::parse_expression(r#""current_user""#),
            Some(ExprIr::ColumnRef("current_user".into()))
        );
    }
}
