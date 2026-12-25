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
                let mut analyze = false;
                for opt in opts.explain_options() {
                    let Some(name_node) = opt.explain_option_name() else {
                        continue;
                    };
                    let Some(name) = Self::first_non_trivia_ident(name_node.syntax()) else {
                        continue;
                    };
                    if !matches!(name.as_str(), "analyze" | "analyse") {
                        continue;
                    }
                    // Omitted boolean value in `EXPLAIN (ANALYZE)` defaults to true; last option wins.
                    let is_false = opt.explain_option_value().is_some_and(|val| {
                        let raw = val.syntax().text().to_string();
                        let trimmed = raw.trim().trim_matches('\'').to_ascii_lowercase();
                        matches!(trimmed.as_str(), "false" | "off" | "0" | "no")
                    });
                    analyze = !is_false;
                }
                analyze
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
        let mut where_system_columns = Vec::new();
        if let Some(wc) = copy.where_clause() {
            for tok in wc.syntax().descendants_with_tokens() {
                if let Some(t) = tok.as_token()
                    && matches!(t.kind(), squawk_syntax::SyntaxKind::IDENT)
                {
                    let lower = Self::resolve_identifier_token(t.text()).to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "ctid" | "xmin" | "xmax" | "cmin" | "cmax" | "tableoid"
                    ) && !where_system_columns.contains(&lower)
                    {
                        where_system_columns.push(lower);
                    }
                }
            }
        }
        let mut freeze = false;
        let mut format: Option<String> = None;
        for opt in copy.copy_legacy_options() {
            if let Some(ident) = Self::first_non_trivia_ident(opt.syntax()) {
                if ident.eq_ignore_ascii_case("freeze") {
                    freeze = true;
                } else if ident.eq_ignore_ascii_case("binary") {
                    format = Some("binary".to_string());
                } else if ident.eq_ignore_ascii_case("csv") {
                    format = Some("csv".to_string());
                } else if ident.eq_ignore_ascii_case("json") {
                    format = Some("json".to_string());
                }
            }
        }
        let mut on_error: Option<String> = None;
        let mut reject_limit: Option<String> = None;
        let mut header: Option<String> = None;
        let mut force_array = false;
        if let Some(opts) = copy.copy_option_list() {
            for opt in opts.copy_options() {
                let Some(key) = opt
                    .copy_option_key()
                    .and_then(|k| Self::first_non_trivia_ident(k.syntax()))
                else {
                    continue;
                };
                let val_str = opt.copy_option_value().map(|val| {
                    val.syntax()
                        .text()
                        .to_string()
                        .trim()
                        .trim_matches('\'')
                        .to_string()
                });
                if key.eq_ignore_ascii_case("freeze") {
                    let is_false = val_str.as_deref().is_some_and(|trimmed| {
                        matches!(
                            trimmed.to_ascii_lowercase().as_str(),
                            "false" | "off" | "0" | "no" | "f" | "n"
                        )
                    });
                    freeze = !is_false;
                } else if key.eq_ignore_ascii_case("format") {
                    format = Some(val_str.unwrap_or_default());
                } else if key.eq_ignore_ascii_case("on_error") {
                    on_error = Some(val_str.unwrap_or_default());
                } else if key.eq_ignore_ascii_case("reject_limit") {
                    reject_limit = Some(val_str.unwrap_or_default());
                } else if key.eq_ignore_ascii_case("header") {
                    header = Some(val_str.unwrap_or_else(|| "true".to_string()));
                } else if key.eq_ignore_ascii_case("force_array") {
                    let is_false = val_str.as_deref().is_some_and(|trimmed| {
                        matches!(
                            trimmed.to_ascii_lowercase().as_str(),
                            "false" | "off" | "0" | "no" | "f" | "n"
                        )
                    });
                    force_array = !is_false;
                }
            }
        }
        let query_stmt = copy
            .copy_query()
            .and_then(|q| q.preparable_stmt())
            .map(|ps| Self::extract_preparable_stmt(&ps))
            .unwrap_or_default();

        Some(StatementFact::Copy(CopyFact {
            target,
            columns,
            is_from,
            has_where,
            is_query,
            freeze,
            format,
            on_error,
            reject_limit,
            header,
            force_array,
            where_system_columns,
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
                .map(|es| Self::extract_explain_stmt(&es))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Some(StatementFact::Explain(ExplainFact { is_analyze, inner }))
    }

    fn extract_explain_stmt(stmt: &ast::ExplainStmt) -> Vec<StatementFact> {
        match stmt {
            ast::ExplainStmt::CreateTableAs(n) => {
                Self::extract_create_table_as(n).into_iter().collect()
            }
            ast::ExplainStmt::CreateMaterializedView(n) => {
                Self::extract_create_materialized_view(n)
                    .into_iter()
                    .collect()
            }
            ast::ExplainStmt::SelectInto(n) => Self::extract_select_into(n).into_iter().collect(),
            ast::ExplainStmt::Insert(n) => Self::extract_insert_dml(n).into_iter().collect(),
            ast::ExplainStmt::Update(n) => Self::extract_update_dml(n).into_iter().collect(),
            ast::ExplainStmt::Delete(n) => Self::extract_delete_dml(n).into_iter().collect(),
            ast::ExplainStmt::Merge(n) => Self::extract_merge_dml(n).into_iter().collect(),
            ast::ExplainStmt::Execute(_) => vec![StatementFact::Execute],
            ast::ExplainStmt::Select(n) => Self::extract_select_facts(n),
            ast::ExplainStmt::Refresh(n) => Self::extract_refresh(n).into_iter().collect(),
            ast::ExplainStmt::CompoundSelect(_)
            | ast::ExplainStmt::ParenSelect(_)
            | ast::ExplainStmt::Table(_)
            | ast::ExplainStmt::Values(_)
            | ast::ExplainStmt::Declare(_) => Vec::new(),
        }
    }

    fn extract_select_facts(select: &ast::Select) -> Vec<StatementFact> {
        let mut facts = Vec::new();
        let mut cte_dml = Self::extract_with_clause_dml_facts(select.with_clause());
        if let Some(mut primary) = cte_dml.pop() {
            primary.cte_dml_facts.splice(0..0, cte_dml);
            facts.push(StatementFact::Dml(primary));
        }
        if let Some(set_cfg) = Self::extract_select_set_config(select) {
            facts.push(set_cfg);
        }
        facts
    }

    fn extract_preparable_stmt(stmt: &ast::PreparableStmt) -> Vec<StatementFact> {
        match stmt {
            ast::PreparableStmt::Insert(n) => Self::extract_insert_dml(n).into_iter().collect(),
            ast::PreparableStmt::Update(n) => Self::extract_update_dml(n).into_iter().collect(),
            ast::PreparableStmt::Delete(n) => Self::extract_delete_dml(n).into_iter().collect(),
            ast::PreparableStmt::Merge(n) => Self::extract_merge_dml(n).into_iter().collect(),
            ast::PreparableStmt::SelectInto(n) => {
                Self::extract_select_into(n).into_iter().collect()
            }
            ast::PreparableStmt::Select(n) => Self::extract_select_facts(n),
            ast::PreparableStmt::CompoundSelect(_)
            | ast::PreparableStmt::ParenSelect(_)
            | ast::PreparableStmt::Table(_)
            | ast::PreparableStmt::Values(_) => Vec::new(),
        }
    }

    pub(super) fn extract_prepare(prepare: &ast::Prepare) -> Option<StatementFact> {
        let name = prepare
            .name()
            .and_then(|n| Self::first_non_trivia_ident(n.syntax()))?;
        let (stmt, query_relations, query_columns) = match prepare.stmt() {
            Some(ps) => {
                let stmt = Self::extract_preparable_stmt(&ps);
                let (query_relations, query_columns) = match &ps {
                    ast::PreparableStmt::Select(_)
                    | ast::PreparableStmt::CompoundSelect(_)
                    | ast::PreparableStmt::ParenSelect(_)
                    | ast::PreparableStmt::Table(_) => (
                        Self::extract_view_dependencies(ps.syntax()),
                        Self::extract_view_column_dependencies(ps.syntax()),
                    ),
                    _ => (Vec::new(), Vec::new()),
                };
                (stmt, query_relations, query_columns)
            }
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Some(StatementFact::Prepare(PrepareFact {
            name,
            stmt,
            query_relations,
            query_columns,
        }))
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
