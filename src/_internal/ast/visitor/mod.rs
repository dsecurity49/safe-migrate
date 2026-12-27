//! Top-level SQL AST visitor that converts `squawk_syntax` parse trees into typed [`StatementFact`]s.
//!
//! [`AstVisitor::extract`] dispatches each parsed SQL statement to domain-specific extractors
//! (`tables`, `alter_table`, `views`, `indexes`, `routines`, `dml`, `roles`, `grants`, etc.)
//! without consulting catalog state or `search_path`.

use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::facts::IndexStatisticsColumn;
use crate::_internal::analysis::facts::{
    AggregateArgumentFact, AggregateBindingFact, AggregateCandidateFact, AggregateOnlyClauseFact,
    AggregateReferenceFact, AggregateScopeFact, AlterIndexActionFact, AlterTableActionFact,
    AlterTypeActionFact, AlterTypeFact, ColumnFact, CreateTypeFact, FkFact, LikePropertiesFact,
    LikeSourceFact, LockModeFact, PersistenceFact, ReindexTargetKindFact, RelationTargetFact,
    ReplicaIdentityFact, ResetSettingTarget, SearchPathTarget, StatementFact, TableConstraintFact,
    TimeoutSetting, TimeoutSettingValue, TypeCreationKind,
};
use crate::_internal::ast::identifiers::{Ident, QualifiedName};
use crate::_internal::model::index::{IndexOrder, IndexPredicate, WrittenName};
use squawk_syntax::ast::{
    AlterColumnOption, AlterConstraint, AlterDomain, AlterIndex, AlterSequence, AlterTable,
    AlterTableAction, AlterTrigger, AlterType, AstNode, AttachPartition, Column, ColumnConstraint,
    Constraint, CreateDatabase, CreateDomain, CreateIndex, CreateMaterializedView, CreatePolicy,
    CreateSequence, CreateTable, CreateTableAs, CreateTrigger, CreateType, CreateView, CteName,
    DetachPartition, DropDomain, DropIndex, DropMaterializedView, DropPolicy, DropSequence,
    DropTable, DropTrigger, DropType, DropView, Grant, HasSelectTail, Lock, NameRef, PartitionBy,
    PartitionType, Path, PathRef, PathSegment, PathSegmentRef, RelationNameRef, ReleaseSavepoint,
    Revoke, RevokeCommand, Rollback, SchemaRef, SelectInto, Set, SetSchema, Stmt, TableArg,
    TableConstraint, Truncate,
};
use squawk_syntax::{SyntaxKind, ast};

mod alter_table;
mod databases;
mod dml;
mod extensibility;
mod extensions;
mod fdw;
mod grants;
mod indexes;
mod names;
mod publications;
mod roles;
mod routines;
mod schemas;
mod sequences;
mod session_ops;
mod settings;
mod tables;
mod transactions;
mod triggers_policies;
mod types;
mod views;

/// The `pg_catalog` aggregate function names. A call to one of these in a view
/// target list makes the view non-updatable; the analyzer resolves no catalog
/// functions, so the names are listed rather than looked up. An aggregate in
/// another schema is not recognised and stays unknown.
const BUILTIN_AGGREGATES: &[&str] = &[
    "any_value",
    "array_agg",
    "avg",
    "bit_and",
    "bit_or",
    "bit_xor",
    "bool_and",
    "bool_or",
    "corr",
    "count",
    "covar_pop",
    "covar_samp",
    "cume_dist",
    "dense_rank",
    "every",
    "json_agg",
    "json_agg_strict",
    "json_object_agg",
    "json_object_agg_strict",
    "json_object_agg_unique",
    "json_object_agg_unique_strict",
    "jsonb_agg",
    "jsonb_agg_strict",
    "jsonb_object_agg",
    "jsonb_object_agg_strict",
    "jsonb_object_agg_unique",
    "jsonb_object_agg_unique_strict",
    "max",
    "min",
    "mode",
    "percent_rank",
    "percentile_cont",
    "percentile_disc",
    "range_agg",
    "range_intersect_agg",
    "rank",
    "regr_avgx",
    "regr_avgy",
    "regr_count",
    "regr_intercept",
    "regr_r2",
    "regr_slope",
    "regr_sxx",
    "regr_sxy",
    "regr_syy",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "string_agg",
    "sum",
    "var_pop",
    "var_samp",
    "variance",
    "xmlagg",
];

/// A view query's updatability under two readings of its unqualified
/// aggregate-named calls, plus those calls for the resolver to place.
///
/// The visitor cannot know the search path, so it hands both readings and the
/// calls to the resolver, which can tell a built-in aggregate from a
/// same-named overload.
struct ViewUpdatabilityOutcome {
    /// The verdict when every unqualified aggregate-named call is its built-in
    /// aggregate.
    with_aggregates: crate::_internal::analysis::facts::ViewUpdatabilityFact,
    /// The verdict when none of them is.
    without_aggregates: crate::_internal::analysis::facts::ViewUpdatabilityFact,
    aggregate_candidates: Vec<AggregateCandidateFact>,
    /// The base relation's alias, or its name when no alias is written.
    select_source_name: Option<String>,
}

impl ViewUpdatabilityOutcome {
    /// A verdict no search path can change, carrying nothing to resolve.
    fn settled(verdict: crate::_internal::analysis::facts::ViewUpdatabilityFact) -> Self {
        Self {
            with_aggregates: verdict,
            without_aggregates: verdict,
            aggregate_candidates: Vec::new(),
            select_source_name: None,
        }
    }
}

/// Stateless AST visitor that extracts typed [`StatementFact`]s from parsed SQL statements.
pub(crate) struct AstVisitor;

impl AstVisitor {
    fn expr_columns(expr: crate::_internal::analysis::expr_ir::ExprIr) -> Vec<String> {
        fn walk(expr: crate::_internal::analysis::expr_ir::ExprIr, columns: &mut Vec<String>) {
            use crate::_internal::analysis::expr_ir::ExprIr;
            match expr {
                ExprIr::ColumnRef(name) => {
                    if !columns.contains(&name) {
                        columns.push(name);
                    }
                }
                ExprIr::FunctionCall { args, .. } => {
                    for arg in args {
                        walk(arg, columns);
                    }
                }
                ExprIr::BinaryOp { left, right, .. } => {
                    walk(*left, columns);
                    walk(*right, columns);
                }
                ExprIr::Cast { expr, .. } | ExprIr::UnaryOp { expr, .. } => walk(*expr, columns),
                ExprIr::Literal(_) | ExprIr::Sentinel(_) | ExprIr::Omitted => {}
            }
        }
        let mut columns = Vec::new();
        walk(expr, &mut columns);
        columns
    }

    fn expr_columns_with_completeness(
        expr: crate::_internal::analysis::expr_ir::ExprIr,
    ) -> (Vec<String>, bool) {
        let complete = !expr.contains_opaque();
        (Self::expr_columns(expr), complete)
    }

    fn resolve_string_literal(literal: &ast::Literal) -> Option<String> {
        if !literal.is_string() {
            return None;
        }
        Some(literal.decoded_value()?.into_text())
    }

    /// Parses a non-negative integer expression using `squawk_syntax` radix/underscore decoding,
    /// unwrapping parentheses, casts, and unary `+`.
    fn resolve_u64_expr(expr: &ast::Expr) -> Option<u64> {
        match expr.unparen() {
            ast::Expr::Literal(lit) => lit.integer_value_u64(),
            ast::Expr::CastExpr(cast) => cast.expr().and_then(|e| Self::resolve_u64_expr(&e)),
            ast::Expr::PrefixExpr(prefix)
                if matches!(prefix.op(), Some(ast::PrefixOp::Plus(_))) =>
            {
                prefix.expr().and_then(|e| Self::resolve_u64_expr(&e))
            }
            _ => None,
        }
    }

    /// Parses a signed 64-bit integer expression (including PG 16+ `1_000`, `0x10`, `0o20`, `0b10`
    /// literals and unary `-`/`+` prefix operators).
    fn resolve_i64_expr(expr: &ast::Expr) -> Option<i64> {
        match expr.unparen() {
            ast::Expr::Literal(lit) => i64::try_from(lit.integer_value_u64()?).ok(),
            ast::Expr::PrefixExpr(prefix) => {
                let inner = prefix.expr()?.unparen();
                match prefix.op()? {
                    ast::PrefixOp::Plus(_) => Self::resolve_i64_expr(&inner),
                    ast::PrefixOp::Minus(_) => {
                        let ast::Expr::Literal(lit) = inner else {
                            return None;
                        };
                        let mag = lit.integer_value_u64()?;
                        if mag == (i64::MAX as u64) + 1 {
                            Some(i64::MIN)
                        } else {
                            i64::try_from(mag).ok().and_then(i64::checked_neg)
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn resolve_i32_expr(expr: &ast::Expr) -> Option<i32> {
        Self::resolve_i64_expr(expr).and_then(|v| i32::try_from(v).ok())
    }

    fn expr_is_null_literal(expr: &ast::Expr) -> bool {
        matches!(
            expr.unparen().as_literal().and_then(|lit| lit.kind()),
            Some(ast::LitKind::Null(_))
        )
    }

    fn resolve_name(n: PathSegment) -> String {
        Self::identifier_from_name(n.text(), n.is_quoted()).resolve()
    }

    pub(crate) fn resolve_name_ref(nr: &NameRef) -> String {
        Self::identifier_from_name(nr.text(), nr.is_quoted()).resolve()
    }

    fn resolve_ast_identifier(node: &impl AstNode) -> String {
        if let Some(tok) = node
            .syntax()
            .descendants_with_tokens()
            .filter_map(|e| e.into_token())
            .find(|t| !t.kind().is_trivia())
        {
            return Self::resolve_identifier_token(tok.text());
        }
        Self::resolve_identifier_token(node.syntax().text().to_string().trim())
    }

    fn is_and_chain(clause: Option<ast::ChainClause>) -> bool {
        matches!(clause, Some(ast::ChainClause::AndChain(_)))
    }

    fn is_cascade(behavior: Option<ast::DropBehavior>) -> bool {
        matches!(behavior, Some(ast::DropBehavior::Cascade(_)))
    }

    fn is_local(scope: Option<ast::SetScope>) -> bool {
        matches!(scope, Some(ast::SetScope::LocalScope(_)))
    }

    /// True when a non-SELECT statement actually evaluates its embedded expressions at runtime
    /// (excluding stored definitions such as CREATE VIEW, CREATE FUNCTION, CREATE POLICY, etc.).
    pub(crate) fn stmt_executes_embedded_sleep(stmt: &Stmt) -> bool {
        match stmt {
            Stmt::Insert(_)
            | Stmt::Update(_)
            | Stmt::Delete(_)
            | Stmt::Merge(_)
            | Stmt::Call(_)
            | Stmt::CreateTableAs(_)
            | Stmt::Copy(_) => true,
            Stmt::CreateMaterializedView(mv) => {
                !matches!(mv.data_option(), Some(ast::DataOption::WithNoData(_)))
            }
            Stmt::Explain(explain) => Self::explain_is_analyze(explain),
            _ => false,
        }
    }

    /// Detect `pg_sleep`, `pg_sleep_for`, or `pg_sleep_until` calls anywhere inside a statement's syntax tree.
    pub(crate) fn extract_sleep_in_syntax(
        syntax: &squawk_syntax::SyntaxNode,
    ) -> Option<StatementFact> {
        for call in syntax.descendants().filter_map(ast::CallExpr::cast) {
            let Some(callee) = call.expr() else {
                continue;
            };
            let name_text = match callee {
                ast::Expr::NameRef(nr) => Some(Self::resolve_name_ref(&nr)),
                ast::Expr::FieldExpr(fe) => {
                    let schema_ok = match fe.base() {
                        Some(ast::Expr::NameRef(base)) => {
                            Self::resolve_name_ref(&base) == "pg_catalog"
                        }
                        Some(ast::Expr::FieldExpr(inner)) => inner
                            .field()
                            .and_then(|f| f.syntax().first_token())
                            .is_some_and(|t| {
                                Self::resolve_identifier_token(t.text()) == "pg_catalog"
                            }),
                        _ => false,
                    };
                    if schema_ok {
                        fe.field()
                            .and_then(|f| f.syntax().first_token())
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(name) = name_text
                && matches!(
                    name.as_str(),
                    "pg_sleep" | "pg_sleep_for" | "pg_sleep_until"
                )
            {
                return Some(StatementFact::Sleep { function: name });
            }
        }
        None
    }

    /// Extracts `READ ONLY` (`Some(true)`) or `READ WRITE` (`Some(false)`) from a
    /// `BEGIN` / `START TRANSACTION` / `SET TRANSACTION` syntax tree.
    fn extract_tx_read_only(syntax: &squawk_syntax::SyntaxNode) -> Option<bool> {
        let mut saw_read = false;
        let mut result = None;
        for tok in syntax
            .descendants_with_tokens()
            .filter_map(|e| e.into_token())
        {
            if tok.kind().is_trivia() {
                continue;
            }
            if saw_read {
                saw_read = false;
                if tok.kind() == SyntaxKind::ONLY_KW {
                    result = Some(true);
                } else if tok.kind() == SyntaxKind::WRITE_KW {
                    result = Some(false);
                }
            } else if tok.kind() == SyntaxKind::READ_KW {
                saw_read = true;
            }
        }
        result
    }

    /// Extracts `(unquoted_literal, target_type)` pairs from explicit cast expressions
    /// (`'lit'::type` or `CAST('lit' AS type)`) in a statement syntax tree.
    pub(crate) fn extract_literal_type_casts(
        syntax: &squawk_syntax::SyntaxNode,
    ) -> Vec<(String, String)> {
        let mut casts = Vec::new();
        for cast in syntax.descendants().filter_map(ast::CastExpr::cast) {
            let Some(expr) = cast.expr() else {
                continue;
            };
            let Some(ty) = cast.ty() else {
                continue;
            };
            let ast::Expr::Literal(lit) = expr else {
                continue;
            };
            if let Some(unquoted) = Self::resolve_string_literal(&lit) {
                let target_type = ty.syntax().text().to_string().trim().to_string();
                if !target_type.is_empty() {
                    casts.push((unquoted, target_type));
                }
            }
        }
        casts
    }

    pub(crate) fn extract(stmt: &Stmt) -> Option<StatementFact> {
        let syntax = stmt.syntax();
        match stmt {
            Stmt::CreateTable(node) => return Self::extract_create_table(node),
            Stmt::CreateTableAs(node) => return Self::extract_create_table_as(node),
            Stmt::Select(node) => {
                if let Some(fact) = Self::extract_select_set_config(node) {
                    return Some(fact);
                }
                if let Some(fact) = Self::extract_sleep_in_syntax(node.syntax()) {
                    return Some(fact);
                }
            }
            Stmt::SelectInto(node) => return Self::extract_select_into(node),
            Stmt::CreateView(node) => return Self::extract_create_view(node),
            Stmt::CreateMaterializedView(node) => {
                return Self::extract_create_materialized_view(node);
            }
            Stmt::CreateIndex(node) => return Self::extract_create_index(node),
            Stmt::AlterTable(node) => return Self::extract_alter_table(node),
            Stmt::AlterIndex(node) => return Self::extract_alter_index(node),
            Stmt::DropTable(node) => return Self::extract_drop_table(node),
            Stmt::DropView(node) => return Self::extract_drop_view(node),
            Stmt::DropMaterializedView(node) => return Self::extract_drop_materialized_view(node),
            Stmt::DropIndex(node) => return Self::extract_drop_index(node),
            Stmt::Lock(node) => return Self::extract_lock(node),
            Stmt::Truncate(node) => return Self::extract_truncate(node),
            Stmt::Set(node) => return Self::extract_set(node),
            Stmt::Reset(node) => return Self::extract_reset(node),
            Stmt::Grant(node) => return Self::extract_grant(node),
            Stmt::Revoke(node) => return Self::extract_revoke(node),
            Stmt::CreateUser(node) => return Self::extract_create_user(node),
            Stmt::Begin(node) => {
                let read_only = Self::extract_tx_read_only(node.syntax()).unwrap_or(false);
                return Some(StatementFact::BeginTransaction { read_only });
            }
            Stmt::Commit(node) => {
                return Some(match node {
                    ast::Commit::CommitPrepared(_) => StatementFact::OpaqueBlock,
                    ast::Commit::CommitTransaction(transaction)
                        if Self::is_and_chain(transaction.chain_clause()) =>
                    {
                        StatementFact::CommitAndChain
                    }
                    ast::Commit::CommitTransaction(_) => StatementFact::CommitTransaction,
                });
            }
            Stmt::Rollback(node) => return Self::extract_rollback(node),
            Stmt::SavepointCreate(node) => return Some(Self::extract_savepoint(node)),
            Stmt::ReleaseSavepoint(node) => return Some(Self::extract_release_savepoint(node)),
            Stmt::Do(_) => return Some(StatementFact::OpaqueBlock),
            Stmt::Execute(_) => return Some(StatementFact::Execute),
            Stmt::SetRole(node) => return Self::extract_set_role(node),
            Stmt::ResetRole(_) => {
                return Some(StatementFact::SetRole {
                    role: None,
                    local: false,
                    is_session_auth: false,
                });
            }
            Stmt::SetSessionAuth(node) => return Self::extract_set_session_auth(node),
            Stmt::ResetSessionAuth(_) => {
                return Some(StatementFact::SetRole {
                    role: None,
                    local: false,
                    is_session_auth: true,
                });
            }
            Stmt::Vacuum(node) => {
                let relations = node
                    .table_and_columns_list()
                    .map(|list| {
                        list.table_and_columnss()
                            .filter_map(|tc| {
                                tc.table_relation_name()
                                    .and_then(|rn| rn.table_name_ref())
                                    .and_then(|tr| tr.path_ref())
                                    .and_then(|path| Self::path_ref_to_qualified_name(&path))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut only_database_stats = false;
                let mut invalid_option: Option<String> = None;
                if let Some(opt_list) = node.vacuum_option_list() {
                    for opt in opt_list.vacuum_options() {
                        let Some(name_node) = opt.vacuum_option_name() else {
                            continue;
                        };
                        let opt_name = Self::resolve_identifier_token(
                            name_node.syntax().text().to_string().trim(),
                        );
                        let low = opt_name.to_ascii_lowercase();
                        let known = matches!(
                            low.as_str(),
                            "full"
                                | "freeze"
                                | "verbose"
                                | "analyze"
                                | "analyse"
                                | "disable_page_skipping"
                                | "skip_locked"
                                | "index_cleanup"
                                | "process_main"
                                | "process_toast"
                                | "truncate"
                                | "parallel"
                                | "skip_database_stats"
                                | "only_database_stats"
                                | "buffer_usage_limit"
                        );
                        if !known && invalid_option.is_none() {
                            invalid_option = Some(opt_name);
                        } else if low == "only_database_stats" {
                            let is_false = opt.vacuum_option_value().is_some_and(|val| {
                                let raw = val.syntax().text().to_string();
                                let trimmed = raw.trim().trim_matches('\'').to_ascii_lowercase();
                                matches!(trimmed.as_str(), "false" | "off" | "0" | "no" | "f" | "n")
                            });
                            if !is_false {
                                only_database_stats = true;
                            }
                        }
                    }
                }
                return Some(StatementFact::Vacuum {
                    relations,
                    is_full: node.is_full(),
                    only_database_stats,
                    invalid_option,
                });
            }
            Stmt::Repack(node) => {
                let relations = node
                    .table_and_columns_list()
                    .map(|list| {
                        list.table_and_columnss()
                            .filter_map(|tc| {
                                tc.table_relation_name()
                                    .and_then(|rn| rn.table_name_ref())
                                    .and_then(|tr| tr.path_ref())
                                    .and_then(|path| Self::path_ref_to_qualified_name(&path))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut concurrently = false;
                let mut invalid_option: Option<String> = None;
                if let Some(opt_list) = node.option_item_list() {
                    for opt in opt_list.option_items() {
                        let opt_name = opt
                            .option_item_key()
                            .and_then(|k| k.ident_token())
                            .map(|t| Self::resolve_identifier_token(t.text()))
                            .or_else(|| {
                                opt.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| !t.kind().is_trivia())
                                    .map(|t| Self::resolve_identifier_token(t.text()))
                            });
                        let Some(opt_name) = opt_name else {
                            continue;
                        };
                        let low = opt_name.to_ascii_lowercase();
                        let known = matches!(
                            low.as_str(),
                            "concurrently" | "verbose" | "analyze" | "analyse"
                        );
                        if !known && invalid_option.is_none() {
                            invalid_option = Some(opt_name);
                        } else if low == "concurrently" {
                            let val_text = opt.option_item_value().and_then(|v| {
                                v.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| !t.kind().is_trivia())
                                    .map(|t| t.text().to_string())
                            });
                            match val_text {
                                None => concurrently = true,
                                Some(val) => {
                                    match crate::_internal::analysis::settings::parse_guc_boolean(
                                        &val,
                                    ) {
                                        Some(b) => concurrently = b,
                                        None => {
                                            if invalid_option.is_none() {
                                                invalid_option =
                                                    Some(format!("concurrently {val}"));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let using_index = node.using_index().and_then(|u| {
                    u.index_ref().map(|n| {
                        let quoted = n.syntax().first_token().is_some_and(|t| {
                            let text = t.text();
                            text.starts_with('"')
                                || text.starts_with("U&\"")
                                || text.starts_with("u&\"")
                        });
                        QualifiedName::new(
                            None,
                            Ident::new(Self::resolve_ast_identifier(&n), quoted),
                        )
                    })
                });
                return Some(StatementFact::Repack {
                    relations,
                    concurrently,
                    using_index,
                    invalid_option,
                });
            }
            Stmt::Wait(_) => {
                return Some(StatementFact::Wait);
            }
            Stmt::Reindex(node) => return Self::extract_reindex_fact(node),
            Stmt::Insert(node) => return Self::extract_insert_dml(node),
            Stmt::Update(node) => return Self::extract_update_dml(node),
            Stmt::Delete(node) => return Self::extract_delete_dml(node),
            Stmt::Merge(node) => return Self::extract_merge_dml(node),
            Stmt::Copy(node) => return Self::extract_copy(node),
            Stmt::Call(node) => return Self::extract_call(node),
            Stmt::Explain(node) => return Self::extract_explain(node),
            Stmt::Prepare(node) => return Self::extract_prepare(node),
            Stmt::Deallocate(node) => return Self::extract_deallocate(node),
            _ => {}
        }

        if let Some(node) = ast::CreateSchema::cast(syntax.clone()) {
            return Self::extract_create_schema(&node);
        }
        if let Some(node) = ast::AlterSchema::cast(syntax.clone()) {
            return Self::extract_alter_schema(&node);
        }
        if let Some(node) = ast::DropSchema::cast(syntax.clone()) {
            return Self::extract_drop_schema(&node);
        }

        if let Some(node) = ast::AlterView::cast(syntax.clone()) {
            return Self::extract_alter_view(&node);
        }
        if let Some(node) = ast::AlterMaterializedView::cast(syntax.clone()) {
            return Self::extract_alter_materialized_view(&node);
        }
        if let Some(node) = ast::Refresh::cast(syntax.clone()) {
            return Self::extract_refresh(&node);
        }

        if let Some(node) = CreateSequence::cast(syntax.clone()) {
            return Self::extract_create_sequence(&node);
        }
        if let Some(node) = AlterSequence::cast(syntax.clone()) {
            return Self::extract_alter_sequence(&node);
        }
        if let Some(node) = DropSequence::cast(syntax.clone()) {
            return Self::extract_drop_sequence(&node);
        }
        if let Some(node) = ast::CreateExtension::cast(syntax.clone()) {
            return Self::extract_create_extension(&node);
        }
        if let Some(node) = ast::AlterExtension::cast(syntax.clone()) {
            return Self::extract_alter_extension(&node);
        }
        if let Some(node) = ast::DropExtension::cast(syntax.clone()) {
            return Self::extract_drop_extension(&node);
        }
        if let Some(node) = CreateType::cast(syntax.clone()) {
            return Self::extract_create_type(&node);
        }
        if let Some(node) = AlterType::cast(syntax.clone()) {
            return Self::extract_alter_type(&node);
        }
        if let Some(node) = CreateDomain::cast(syntax.clone()) {
            return Self::extract_create_domain(&node);
        }
        if let Some(node) = AlterDomain::cast(syntax.clone()) {
            return Self::extract_alter_domain(&node);
        }
        if let Some(node) = DropType::cast(syntax.clone()) {
            return Self::extract_drop_type(&node);
        }
        if let Some(node) = DropDomain::cast(syntax.clone()) {
            return Self::extract_drop_domain(&node);
        }
        if let Some(node) = CreatePolicy::cast(syntax.clone()) {
            return Self::extract_create_policy(&node);
        }
        if let Some(node) = ast::AlterPolicy::cast(syntax.clone()) {
            return Self::extract_alter_policy(&node);
        }
        if let Some(node) = DropPolicy::cast(syntax.clone()) {
            return Self::extract_drop_policy(&node);
        }
        if let Some(node) = ast::CreateRule::cast(syntax.clone()) {
            return Self::extract_create_rule(&node);
        }
        if let Some(node) = ast::AlterRule::cast(syntax.clone()) {
            return Self::extract_alter_rule(&node);
        }
        if let Some(node) = ast::DropRule::cast(syntax.clone()) {
            return Self::extract_drop_rule(&node);
        }
        if let Some(node) = CreateTrigger::cast(syntax.clone()) {
            return Self::extract_create_trigger(&node);
        }
        if let Some(node) = DropTrigger::cast(syntax.clone()) {
            return Self::extract_drop_trigger(&node);
        }
        if let Some(node) = AlterTrigger::cast(syntax.clone()) {
            return Self::extract_alter_trigger(&node);
        }
        if let Some(comment) = ast::CommentOn::cast(syntax.clone()) {
            if let Some(obj) = comment.comment_object() {
                let target_path = match obj {
                    ast::CommentObject::ObjectTable(o) => {
                        o.syntax().descendants().find_map(ast::PathRef::cast)
                    }
                    ast::CommentObject::ObjectView(o) => {
                        o.syntax().descendants().find_map(ast::PathRef::cast)
                    }
                    ast::CommentObject::ObjectMaterializedView(o) => {
                        o.syntax().descendants().find_map(ast::PathRef::cast)
                    }
                    ast::CommentObject::ObjectIndex(o) => {
                        o.syntax().descendants().find_map(ast::PathRef::cast)
                    }
                    ast::CommentObject::ObjectSequence(o) => {
                        o.syntax().descendants().find_map(ast::PathRef::cast)
                    }
                    ast::CommentObject::ObjectColumn(o) => {
                        let mut parts: Vec<Ident> = Vec::new();
                        let mut past_kw = false;
                        for elem in o.syntax().descendants_with_tokens() {
                            if let Some(tok) = elem.into_token() {
                                if tok.kind() == SyntaxKind::COLUMN_KW {
                                    past_kw = true;
                                    continue;
                                }
                                if !past_kw
                                    || tok.kind() == SyntaxKind::WHITESPACE
                                    || tok.kind() == SyntaxKind::DOT
                                {
                                    continue;
                                }
                                if tok.kind() == SyntaxKind::IDENT || tok.kind().is_keyword() {
                                    parts.push(Self::identifier_from_token(tok.text()));
                                }
                            }
                        }
                        if parts.len() == 2 {
                            let column = parts[1].resolve();
                            let relation = QualifiedName::new(None, parts[0].clone());
                            return Some(StatementFact::CommentOnColumn { relation, column });
                        } else if parts.len() >= 3 {
                            let column = parts[parts.len() - 1].resolve();
                            let table = parts[parts.len() - 2].clone();
                            let schema = parts[parts.len() - 3].clone();
                            let relation = QualifiedName::new(Some(schema), table);
                            return Some(StatementFact::CommentOnColumn { relation, column });
                        }
                        None
                    }
                    ast::CommentObject::ObjectSchema(o) => {
                        let mut past_kw = false;
                        for elem in o.syntax().descendants_with_tokens() {
                            if let Some(tok) = elem.into_token() {
                                if tok.kind() == SyntaxKind::SCHEMA_KW {
                                    past_kw = true;
                                    continue;
                                }
                                if !past_kw || tok.kind() == SyntaxKind::WHITESPACE {
                                    continue;
                                }
                                let schema = Self::resolve_identifier_token(tok.text());
                                return Some(StatementFact::CommentOnSchema { schema });
                            }
                        }
                        None
                    }
                    ast::CommentObject::ObjectType(o) => {
                        let ty = o
                            .ty()
                            .map(|r| r.syntax().text().to_string().trim().to_string())
                            .unwrap_or_default();
                        if !ty.is_empty() {
                            return Some(StatementFact::CommentOnType { ty });
                        }
                        None
                    }
                    ast::CommentObject::ObjectConstraint(o) => {
                        if let Some(c_ref) = o.constraint_name_ref() {
                            let constraint = Self::resolve_identifier_token(
                                c_ref.syntax().text().to_string().trim(),
                            );
                            let table = o
                                .table_name_ref()
                                .and_then(|t| t.path_ref())
                                .and_then(|p| Self::path_ref_to_qualified_name(&p));
                            let domain = o
                                .domain_ref()
                                .map(|d| d.syntax().text().to_string().trim().to_string())
                                .filter(|s| !s.is_empty());
                            if !constraint.is_empty() && (table.is_some() || domain.is_some()) {
                                return Some(StatementFact::CommentOnConstraint {
                                    table,
                                    domain,
                                    constraint,
                                });
                            }
                        }
                        None
                    }
                    ast::CommentObject::ObjectFunction(o) => {
                        if let Some(sig) = o.function_sig()
                            && let Some(path) = sig.function_name_ref().and_then(|r| r.path_ref())
                            && let Some(name) = Self::path_ref_to_qualified_name(&path)
                        {
                            let arg_types = sig.param_list().map(|pl| {
                                pl.params()
                                    .filter_map(|p| {
                                        p.func_type().map(|t| {
                                            t.syntax().text().to_string().trim().to_string()
                                        })
                                    })
                                    .collect::<Vec<_>>()
                            });
                            return Some(StatementFact::CommentOnFunction { name, arg_types });
                        }
                        None
                    }
                    _ => None,
                };
                if let Some(path) = target_path
                    && let Some(target) = Self::path_ref_to_qualified_name(&path)
                {
                    return Some(StatementFact::CommentOnRelation { target });
                }
            }
            return Some(StatementFact::SchemaNeutralNoop);
        }

        if let Some(node) = ast::PrepareTransaction::cast(syntax.clone()) {
            let name = node
                .literal()
                .and_then(|literal| Self::resolve_string_literal(&literal))
                .unwrap_or_default();
            return Some(StatementFact::PrepareTransaction { name });
        }
        if let Some(node) = ast::SetTransaction::cast(syntax.clone()) {
            let read_only = if node.session_characteristics().is_some() {
                None
            } else {
                Self::extract_tx_read_only(node.syntax())
            };
            return Some(StatementFact::SetTransaction { read_only });
        }
        if let Some(node) = ast::Discard::cast(syntax.clone()) {
            let all = node.discard_target().is_some_and(|t| {
                t.syntax()
                    .descendants_with_tokens()
                    .filter_map(|e| e.into_token())
                    .any(|tok| tok.kind() == SyntaxKind::ALL_KW)
            });
            return Some(StatementFact::Discard { all });
        }
        if ast::SetConstraints::cast(syntax.clone()).is_some() {
            return Some(StatementFact::SetConstraints);
        }

        if let Some(node) = ast::CreateFunction::cast(syntax.clone()) {
            return Self::extract_create_function(&node);
        }
        if let Some(node) = ast::AlterFunction::cast(syntax.clone()) {
            return Self::extract_alter_function(&node);
        }
        if let Some(node) = ast::DropFunction::cast(syntax.clone()) {
            return Self::extract_drop_function(&node);
        }
        if let Some(node) = ast::CreateProcedure::cast(syntax.clone()) {
            return Self::extract_create_procedure(&node);
        }
        if let Some(node) = ast::AlterProcedure::cast(syntax.clone()) {
            return Self::extract_alter_procedure(&node);
        }
        if let Some(node) = ast::DropProcedure::cast(syntax.clone()) {
            return Self::extract_drop_procedure(&node);
        }
        if let Some(node) = ast::CreateAggregate::cast(syntax.clone()) {
            return Self::extract_create_aggregate(&node);
        }
        if let Some(node) = ast::AlterAggregate::cast(syntax.clone()) {
            return Self::extract_alter_aggregate(&node);
        }
        if let Some(node) = ast::DropAggregate::cast(syntax.clone()) {
            return Self::extract_drop_aggregate(&node);
        }
        if let Some(node) = ast::AlterRoutine::cast(syntax.clone()) {
            return Self::extract_alter_routine(&node);
        }
        if let Some(node) = ast::DropRoutine::cast(syntax.clone()) {
            return Self::extract_drop_routine(&node);
        }
        if let Some(node) = ast::CreatePublication::cast(syntax.clone()) {
            return Self::extract_create_publication(&node);
        }
        if let Some(node) = ast::AlterPublication::cast(syntax.clone()) {
            return Self::extract_alter_publication(&node);
        }
        if let Some(node) = ast::DropPublication::cast(syntax.clone()) {
            return Self::extract_drop_publication(&node);
        }
        if let Some(node) = ast::CreateSubscription::cast(syntax.clone()) {
            return Self::extract_create_subscription(&node);
        }
        if let Some(node) = ast::AlterSubscription::cast(syntax.clone()) {
            return Self::extract_alter_subscription(&node);
        }
        if let Some(node) = ast::DropSubscription::cast(syntax.clone()) {
            return Self::extract_drop_subscription(&node);
        }
        if let Some(node) = ast::CreateRole::cast(syntax.clone()) {
            return Self::extract_create_role(&node);
        }
        if let Some(node) = ast::CreateGroup::cast(syntax.clone()) {
            return Self::extract_create_group(&node);
        }
        if let Some(node) = ast::AlterRole::cast(syntax.clone()) {
            return Self::extract_alter_role(&node);
        }
        if let Some(node) = ast::AlterUser::cast(syntax.clone()) {
            return Self::extract_alter_user(&node);
        }
        if let Some(node) = ast::AlterGroup::cast(syntax.clone()) {
            return Self::extract_alter_group(&node);
        }
        if let Some(node) = ast::DropRole::cast(syntax.clone()) {
            return Self::extract_drop_role(&node);
        }
        if let Some(node) = ast::DropUser::cast(syntax.clone()) {
            return Self::extract_drop_user(&node);
        }
        if let Some(node) = ast::DropGroup::cast(syntax.clone()) {
            return Self::extract_drop_group(&node);
        }
        if let Some(node) = ast::AlterDefaultPrivileges::cast(syntax.clone()) {
            return Self::extract_alter_default_privileges(&node);
        }
        if let Some(node) = ast::Reassign::cast(syntax.clone()) {
            return Self::extract_reassign(&node);
        }
        if let Some(node) = ast::DropOwned::cast(syntax.clone()) {
            return Self::extract_drop_owned(&node);
        }
        if let Some(node) = CreateDatabase::cast(syntax.clone()) {
            return Self::extract_create_database(&node);
        }
        if let Some(node) = ast::AlterDatabase::cast(syntax.clone()) {
            return Self::extract_alter_database(&node);
        }
        if let Some(node) = ast::DropDatabase::cast(syntax.clone()) {
            return Self::extract_drop_database(&node);
        }
        if let Some(node) = ast::CreateCast::cast(syntax.clone()) {
            return Self::extract_create_cast(&node);
        }
        if let Some(node) = ast::DropCast::cast(syntax.clone()) {
            return Self::extract_drop_cast(&node);
        }
        if let Some(node) = ast::CreateStatistics::cast(syntax.clone()) {
            return Self::extract_create_statistics(&node);
        }
        if let Some(node) = ast::AlterStatistics::cast(syntax.clone()) {
            return Self::extract_alter_statistics(&node);
        }
        if let Some(node) = ast::DropStatistics::cast(syntax.clone()) {
            return Self::extract_drop_statistics(&node);
        }
        if let Some(node) = ast::Analyze::cast(syntax.clone()) {
            return Self::extract_analyze(&node);
        }
        if let Some(node) = ast::CreateEventTrigger::cast(syntax.clone()) {
            return Self::extract_create_event_trigger(&node);
        }
        if let Some(node) = ast::AlterEventTrigger::cast(syntax.clone()) {
            return Self::extract_alter_event_trigger(&node);
        }
        if let Some(node) = ast::DropEventTrigger::cast(syntax.clone()) {
            return Self::extract_drop_event_trigger(&node);
        }
        if let Some(node) = ast::CreateAccessMethod::cast(syntax.clone()) {
            return Self::extract_create_access_method(&node);
        }
        if let Some(node) = ast::DropAccessMethod::cast(syntax.clone()) {
            return Self::extract_drop_access_method(&node);
        }
        if let Some(node) = ast::CreateTablespace::cast(syntax.clone()) {
            return Self::extract_create_tablespace(&node);
        }
        if let Some(node) = ast::AlterTablespace::cast(syntax.clone()) {
            return Self::extract_alter_tablespace(&node);
        }
        if let Some(node) = ast::DropTablespace::cast(syntax.clone()) {
            return Self::extract_drop_tablespace(&node);
        }
        if let Some(node) = ast::Cluster::cast(syntax.clone()) {
            return Self::extract_cluster(&node);
        }
        if let Some(node) = ast::AlterSystem::cast(syntax.clone()) {
            return Self::extract_alter_system(&node);
        }
        if let Some(node) = ast::CreateForeignDataWrapper::cast(syntax.clone()) {
            return Self::extract_create_foreign_data_wrapper(&node);
        }
        if let Some(node) = ast::AlterForeignDataWrapper::cast(syntax.clone()) {
            return Self::extract_alter_foreign_data_wrapper(&node);
        }
        if let Some(node) = ast::DropForeignDataWrapper::cast(syntax.clone()) {
            return Self::extract_drop_foreign_data_wrapper(&node);
        }
        if let Some(node) = ast::CreateServer::cast(syntax.clone()) {
            return Self::extract_create_server(&node);
        }
        if let Some(node) = ast::AlterServer::cast(syntax.clone()) {
            return Self::extract_alter_server(&node);
        }
        if let Some(node) = ast::DropServer::cast(syntax.clone()) {
            return Self::extract_drop_server(&node);
        }
        if let Some(node) = ast::CreateUserMapping::cast(syntax.clone()) {
            return Self::extract_create_user_mapping(&node);
        }
        if let Some(node) = ast::AlterUserMapping::cast(syntax.clone()) {
            return Self::extract_alter_user_mapping(&node);
        }
        if let Some(node) = ast::DropUserMapping::cast(syntax.clone()) {
            return Self::extract_drop_user_mapping(&node);
        }
        if let Some(node) = ast::CreateForeignTable::cast(syntax.clone()) {
            return Self::extract_create_foreign_table(&node);
        }
        if let Some(node) = ast::AlterForeignTable::cast(syntax.clone()) {
            return Self::extract_alter_foreign_table(&node);
        }
        if let Some(node) = ast::DropForeignTable::cast(syntax.clone()) {
            return Self::extract_drop_foreign_table(&node);
        }
        if let Some(node) = ast::ImportForeignSchema::cast(syntax.clone()) {
            return Self::extract_import_foreign_schema(&node);
        }
        if let Some(node) = ast::CreateLanguage::cast(syntax.clone()) {
            return Self::extract_create_language(&node);
        }
        if let Some(node) = ast::AlterLanguage::cast(syntax.clone()) {
            return Self::extract_alter_language(&node);
        }
        if let Some(node) = ast::DropLanguage::cast(syntax.clone()) {
            return Self::extract_drop_language(&node);
        }
        if let Some(node) = ast::CreateTransform::cast(syntax.clone()) {
            return Self::extract_create_transform(&node);
        }
        if let Some(node) = ast::DropTransform::cast(syntax.clone()) {
            return Self::extract_drop_transform(&node);
        }
        if let Some(node) = ast::CreateOperator::cast(syntax.clone()) {
            return Self::extract_create_operator(&node);
        }
        if let Some(node) = ast::AlterOperator::cast(syntax.clone()) {
            return Self::extract_alter_operator(&node);
        }
        if let Some(node) = ast::DropOperator::cast(syntax.clone()) {
            return Self::extract_drop_operator(&node);
        }
        if let Some(node) = ast::CreateOperatorClass::cast(syntax.clone()) {
            return Self::extract_create_operator_class(&node);
        }
        if let Some(node) = ast::AlterOperatorClass::cast(syntax.clone()) {
            return Self::extract_alter_operator_class(&node);
        }
        if let Some(node) = ast::DropOperatorClass::cast(syntax.clone()) {
            return Self::extract_drop_operator_class(&node);
        }
        if let Some(node) = ast::CreateOperatorFamily::cast(syntax.clone()) {
            return Self::extract_create_operator_family(&node);
        }
        if let Some(node) = ast::AlterOperatorFamily::cast(syntax.clone()) {
            return Self::extract_alter_operator_family(&node);
        }
        if let Some(node) = ast::DropOperatorFamily::cast(syntax.clone()) {
            return Self::extract_drop_operator_family(&node);
        }
        if let Some(node) = ast::CreateCollation::cast(syntax.clone()) {
            return Self::extract_create_collation(&node);
        }
        if let Some(node) = ast::AlterCollation::cast(syntax.clone()) {
            return Self::extract_alter_collation(&node);
        }
        if let Some(node) = ast::DropCollation::cast(syntax.clone()) {
            return Self::extract_drop_collation(&node);
        }
        if let Some(node) = ast::CreateConversion::cast(syntax.clone()) {
            return Self::extract_create_conversion(&node);
        }
        if let Some(node) = ast::AlterConversion::cast(syntax.clone()) {
            return Self::extract_alter_conversion(&node);
        }
        if let Some(node) = ast::DropConversion::cast(syntax.clone()) {
            return Self::extract_drop_conversion(&node);
        }
        if let Some(node) = ast::CreateTextSearchParser::cast(syntax.clone()) {
            return Self::extract_create_ts_parser(&node);
        }
        if let Some(node) = ast::AlterTextSearchParser::cast(syntax.clone()) {
            return Self::extract_alter_ts_parser(&node);
        }
        if let Some(node) = ast::DropTextSearchParser::cast(syntax.clone()) {
            return Self::extract_drop_ts_parser(&node);
        }
        if let Some(node) = ast::CreateTextSearchTemplate::cast(syntax.clone()) {
            return Self::extract_create_ts_template(&node);
        }
        if let Some(node) = ast::AlterTextSearchTemplate::cast(syntax.clone()) {
            return Self::extract_alter_ts_template(&node);
        }
        if let Some(node) = ast::DropTextSearchTemplate::cast(syntax.clone()) {
            return Self::extract_drop_ts_template(&node);
        }
        if let Some(node) = ast::CreateTextSearchDictionary::cast(syntax.clone()) {
            return Self::extract_create_ts_dictionary(&node);
        }
        if let Some(node) = ast::AlterTextSearchDictionary::cast(syntax.clone()) {
            return Self::extract_alter_ts_dictionary(&node);
        }
        if let Some(node) = ast::DropTextSearchDict::cast(syntax.clone()) {
            return Self::extract_drop_ts_dictionary(&node);
        }
        if let Some(node) = ast::CreateTextSearchConfiguration::cast(syntax.clone()) {
            return Self::extract_create_ts_configuration(&node);
        }
        if let Some(node) = ast::AlterTextSearchConfiguration::cast(syntax.clone()) {
            return Self::extract_alter_ts_configuration(&node);
        }
        if let Some(node) = ast::DropTextSearchConfig::cast(syntax.clone()) {
            return Self::extract_drop_ts_configuration(&node);
        }

        None
    }
}

#[cfg(test)]
mod squawk_accessor_tests {
    use super::*;
    use crate::_internal::analysis::facts::{
        DmlInsertSourceFact, DmlValueExprFact, StatementFact, TimeoutSetting, TimeoutSettingValue,
    };

    fn parse_single_fact(sql: &str) -> StatementFact {
        let parsed = squawk_syntax::SourceFile::parse(sql);
        assert!(
            parsed.errors().is_empty(),
            "unexpected parse errors for `{sql}`: {:?}",
            parsed.errors()
        );
        let stmt = parsed.tree().stmts().next().expect("expected statement");
        AstVisitor::extract(&stmt).expect("expected StatementFact")
    }

    #[test]
    fn decodes_pg16_radix_and_underscore_integers_across_ddl_and_dml() {
        let StatementFact::CreateSequence { options, .. } = parse_single_fact(
            "CREATE SEQUENCE s INCREMENT BY 1_000 MINVALUE -0x10 MAXVALUE 0o200 START WITH 0b101;",
        ) else {
            panic!("expected CreateSequence");
        };
        assert_eq!(options.increment, Some(1000));
        assert_eq!(options.min_value, Some(Some(-16)));
        assert_eq!(options.max_value, Some(Some(128)));
        assert_eq!(options.start_value, Some(5));

        let StatementFact::CreateRole(role) =
            parse_single_fact("CREATE ROLE r CONNECTION LIMIT 1_000;")
        else {
            panic!("expected CreateRole");
        };
        assert_eq!(role.connection_limit, Some(1000));

        let StatementFact::Dml(dml) = parse_single_fact("INSERT INTO t SELECT * FROM s LIMIT 0x0;")
        else {
            panic!("expected Dml");
        };
        let Some(DmlInsertSourceFact::Select {
            definitely_empty,
            limit,
            ..
        }) = dml.insert_source
        else {
            panic!("expected Select insert source");
        };
        assert!(definitely_empty);
        assert_eq!(limit, Some(0));
    }

    #[test]
    fn handles_group_by_empty_set_and_const_false_via_typed_ast() {
        let StatementFact::Dml(dml) = parse_single_fact(
            "INSERT INTO t SELECT count(*) FROM s WHERE 1 /*c*/ = 0 GROUP BY f();",
        ) else {
            panic!("expected Dml");
        };
        let Some(DmlInsertSourceFact::Select {
            definitely_empty, ..
        }) = dml.insert_source
        else {
            panic!("expected Select insert source");
        };
        assert!(
            definitely_empty,
            "GROUP BY f() must not be misclassified as an empty grouping set"
        );

        let StatementFact::Dml(dml) = parse_single_fact(
            "INSERT INTO t SELECT count(*) FROM s WHERE NOT TRUE GROUP BY /*c*/ ();",
        ) else {
            panic!("expected Dml");
        };
        let Some(DmlInsertSourceFact::Select {
            definitely_empty, ..
        }) = dml.insert_source
        else {
            panic!("expected Select insert source");
        };
        assert!(
            !definitely_empty,
            "GROUP BY () emits one row even on empty input"
        );

        let StatementFact::Dml(dml) = parse_single_fact(
            "INSERT INTO t SELECT count(*) FROM s WHERE FALSE GROUP BY GROUPING SETS ((a), (b));",
        ) else {
            panic!("expected Dml");
        };
        let Some(DmlInsertSourceFact::Select {
            definitely_empty, ..
        }) = dml.insert_source
        else {
            panic!("expected Select insert source");
        };
        assert!(
            definitely_empty,
            "GROUPING SETS without () must not emit a row on empty input"
        );
    }

    #[test]
    fn decodes_unicode_identifiers_collations_comments_and_set_config() {
        let StatementFact::CreateTable { name, columns, .. } =
            parse_single_fact(r#"CREATE TABLE U&"\0061" (c text COLLATE "my""col");"#)
        else {
            panic!("expected CreateTable");
        };
        assert_eq!(name.name.resolve(), "a");
        assert_eq!(columns[0].collation.as_deref(), Some(r#"my"col"#));

        let StatementFact::CommentOnType { ty } =
            parse_single_fact("COMMENT ON TYPE /*c*/ my_type IS 'hi';")
        else {
            panic!("expected CommentOnType");
        };
        assert_eq!(ty, "my_type");

        let StatementFact::SetTimeout {
            setting,
            value,
            local,
        } = parse_single_fact("SELECT set_config($$lock_timeout$$, E'5s', true);")
        else {
            panic!("expected SetTimeout");
        };
        assert_eq!(setting, TimeoutSetting::Lock);
        assert_eq!(value, TimeoutSettingValue::Milliseconds(5_000));
        assert!(local);

        let StatementFact::Dml(dml) =
            parse_single_fact("INSERT INTO t VALUES (DEFAULT, NULL, $$hi'there$$, E'a\\nb');")
        else {
            panic!("expected Dml");
        };
        let Some(DmlInsertSourceFact::Values { rows, .. }) = dml.insert_source else {
            panic!("expected Values insert source");
        };
        assert_eq!(
            rows,
            vec![vec![
                DmlValueExprFact::Default,
                DmlValueExprFact::ExplicitNull,
                DmlValueExprFact::StringLiteral("hi'there".into()),
                DmlValueExprFact::StringLiteral("a\nb".into()),
            ]]
        );
    }
}
