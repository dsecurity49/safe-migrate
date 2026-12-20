//! AST extractors for session and utility execution statements:
//! `COPY`, `CALL`, `EXPLAIN [ANALYZE]`, `PREPARE`, and `DEALLOCATE`.

use super::AstVisitor;
use crate::_internal::analysis::facts::{
    CallFact, CopyFact, DeallocateFact, ExplainFact, PrepareFact, StatementFact,
};
use squawk_syntax::ast::{self, AstNode};

impl AstVisitor {
    fn first_non_trivia_ident(syntax: &squawk_syntax::SyntaxNode) -> Option<String> {
        syntax
            .descendants_with_tokens()
            .filter_map(|e| e.into_token())
            .find(|tok| !tok.kind().is_trivia())
            .map(|tok| Self::resolve_identifier_token(tok.text()))
    }

    /// Returns `true` when an `EXPLAIN` statement enables `ANALYZE` (or `ANALYSE`),
    /// meaning PostgreSQL actually executes the inner statement rather than only planning it.
    pub(crate) fn explain_is_analyze(explain: &ast::Explain) -> bool {
        match explain.explain_mode() {
            Some(ast::ExplainMode::ExplainAnalyze(_)) => true,
            Some(ast::ExplainMode::ExplainOptionList(opts)) => {
                opts.explain_options().any(|opt| {
                    let Some(name_node) = opt.explain_option_name() else {
                        return false;
                    };
                    let Some(name) = Self::first_non_trivia_ident(name_node.syntax()) else {
                        return false;
                    };
                    if !matches!(name.as_str(), "analyze" | "analyse") {
                        return false;
                    }
                    // Omitted boolean value in `EXPLAIN (ANALYZE)` defaults to true.
                    let is_false = opt.explain_option_value().is_some_and(|val| {
                        let raw = val.syntax().text().to_string();
                        let trimmed = raw.trim().trim_matches('\'').to_ascii_lowercase();
                        matches!(trimmed.as_str(), "false" | "off" | "0" | "no")
                    });
                    !is_false
                })
            }
            Some(ast::ExplainMode::ExplainVerbose(_)) | None => false,
        }
    }

    pub(super) fn extract_copy(copy: &ast::Copy) -> Option<StatementFact> {
        let is_from = matches!(copy.copy_direction(), Some(ast::CopyDirection::CopyFrom(_)));
        let is_query = copy.copy_query().is_some();
        let target = copy
            .copy_table()
            .and_then(|t| t.table_name_ref())
            .and_then(|r| r.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        let columns = copy
            .copy_table()
            .and_then(|t| t.column_ref_list())
            .map(|list| {
                list.column_name_refs()
                    .filter_map(|c| Self::first_non_trivia_ident(c.syntax()))
                    .collect()
            })
            .unwrap_or_default();
        let has_where = copy.where_clause().is_some();
        let query_stmt = copy
            .copy_query()
            .and_then(|q| q.preparable_stmt())
            .and_then(|ps| Self::extract_preparable_stmt(&ps))
            .map(Box::new);

        Some(StatementFact::Copy(CopyFact {
            target,
            columns,
            is_from,
            has_where,
            is_query,
            query_stmt,
        }))
    }

    pub(super) fn extract_call(call: &ast::Call) -> Option<StatementFact> {
        let name = call
            .procedure_name_ref()
            .and_then(|p| p.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))?;
        let arg_count = call.arg_list().map(|al| al.args().count()).unwrap_or(0);
        Some(StatementFact::Call(CallFact { name, arg_count }))
    }

    pub(super) fn extract_explain(explain: &ast::Explain) -> Option<StatementFact> {
        let is_analyze = Self::explain_is_analyze(explain);
        let inner = if is_analyze {
            explain
                .explain_stmt()
                .and_then(|es| Self::extract_explain_stmt(&es))
                .map(Box::new)
        } else {
            None
        };
        Some(StatementFact::Explain(ExplainFact { is_analyze, inner }))
    }

    fn extract_explain_stmt(stmt: &ast::ExplainStmt) -> Option<StatementFact> {
        match stmt {
            ast::ExplainStmt::CreateTableAs(n) => Self::extract_create_table_as(n),
            ast::ExplainStmt::CreateMaterializedView(n) => {
                Self::extract_create_materialized_view(n)
            }
            ast::ExplainStmt::SelectInto(n) => Self::extract_select_into(n),
            ast::ExplainStmt::Insert(n) => Self::extract_insert_dml(n),
            ast::ExplainStmt::Update(n) => Self::extract_update_dml(n),
            ast::ExplainStmt::Delete(n) => Self::extract_delete_dml(n),
            ast::ExplainStmt::Merge(n) => Self::extract_merge_dml(n),
            ast::ExplainStmt::Execute(_) => Some(StatementFact::Execute),
            ast::ExplainStmt::Select(n) => Self::extract_select_set_config(n),
            ast::ExplainStmt::CompoundSelect(_)
            | ast::ExplainStmt::ParenSelect(_)
            | ast::ExplainStmt::Table(_)
            | ast::ExplainStmt::Values(_)
            | ast::ExplainStmt::Declare(_) => None,
        }
    }

    fn extract_preparable_stmt(stmt: &ast::PreparableStmt) -> Option<StatementFact> {
        match stmt {
            ast::PreparableStmt::Insert(n) => Self::extract_insert_dml(n),
            ast::PreparableStmt::Update(n) => Self::extract_update_dml(n),
            ast::PreparableStmt::Delete(n) => Self::extract_delete_dml(n),
            ast::PreparableStmt::Merge(n) => Self::extract_merge_dml(n),
            ast::PreparableStmt::SelectInto(n) => Self::extract_select_into(n),
            ast::PreparableStmt::Select(n) => Self::extract_select_set_config(n),
            ast::PreparableStmt::CompoundSelect(_)
            | ast::PreparableStmt::ParenSelect(_)
            | ast::PreparableStmt::Table(_)
            | ast::PreparableStmt::Values(_) => None,
        }
    }

    pub(super) fn extract_prepare(prepare: &ast::Prepare) -> Option<StatementFact> {
        let name = prepare
            .name()
            .and_then(|n| Self::first_non_trivia_ident(n.syntax()))?;
        Some(StatementFact::Prepare(PrepareFact { name }))
    }

    pub(super) fn extract_deallocate(deallocate: &ast::Deallocate) -> Option<StatementFact> {
        if deallocate.all_token().is_some() {
            return Some(StatementFact::Deallocate(DeallocateFact { name: None }));
        }
        let name = deallocate
            .prepared_statement_ref()
            .and_then(|r| Self::first_non_trivia_ident(r.syntax()))?;
        Some(StatementFact::Deallocate(DeallocateFact {
            name: Some(name),
        }))
    }
}
