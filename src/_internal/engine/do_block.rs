//! Typed PL/pgSQL extraction for `DO` blocks using `squawk_syntax::plpgsql`.
//!
//! PostgreSQL `DO` blocks execute an anonymous procedural code block inside the
//! current (or an implicit single-statement) transaction. Walking the typed
//! `ast::Plpgsql` tree via `ast::Do::plpgsql()` lets standard DDL/DML/lock/sleep
//! rules inspect static statements hidden inside `DO` blocks with exact source
//! ranges mapped back through `$$...$$`, `'...'`, and `E'...'` literals.

use squawk_rowan::TextRange;
use squawk_syntax::{
    SourceFile, SyntaxKind, SyntaxNode,
    ast::{self, AstNode},
    body::BodyLanguage,
    decoded_text::DecodedText,
    plpgsql::Plpgsql,
};

const MAX_NESTING_DEPTH: usize = 4;

pub(crate) enum ExtractedDoKind {
    /// A SQL statement extracted from PL/pgSQL (`PlpgsqlExecSqlStmt`,
    /// `PlpgsqlCallStmt`, `PlpgsqlPerformStmt`, or a static `EXECUTE '...'`).
    Stmt(ast::Stmt),
    /// PL/pgSQL `COMMIT [AND [NO] CHAIN]`.
    Commit { and_chain: bool },
    /// PL/pgSQL `ROLLBACK [AND [NO] CHAIN]`.
    Rollback { and_chain: bool },
    /// Dynamic `EXECUTE` using unquoted `||` concatenation or `format('%s', ...)`.
    UnsafeDynamicExecute { detail: String },
}

pub(crate) struct ExtractedDoItem {
    pub kind: ExtractedDoKind,
    pub is_conditional: bool,
    pub handler_for_scope: Option<usize>,
    pub exception_scopes: Vec<usize>,
    pub source_range: TextRange,
}

pub(crate) struct DoBlockExtraction {
    pub items: Vec<ExtractedDoItem>,
    pub has_exception_handler: bool,
    pub has_opaque_plpgsql: bool,
}

enum ParsedDoPlpgsql {
    Typed(Plpgsql),
    CaseInsensitive {
        tree: ast::Plpgsql,
        decoded: DecodedText,
        has_errors: bool,
    },
}

impl ParsedDoPlpgsql {
    fn from_do(do_node: &ast::Do) -> Option<Self> {
        if let Some(plpgsql) = do_node.plpgsql() {
            return Some(Self::Typed(plpgsql));
        }
        // `ast::Do::plpgsql()` matches quoted LANGUAGE string literals case-sensitively
        // (`'plpgsql'` only), whereas PostgreSQL folds `'PLPGSQL'` case-insensitively.
        let is_plpgsql = match do_node.do_language() {
            None => true,
            Some(lang) => lang
                .language_name()
                .is_some_and(|l| l.name.eq_ignore_ascii_case("plpgsql")),
        };
        if !is_plpgsql {
            return None;
        }
        let decoded = do_node.body()?.decoded_value()?;
        let (green, errors) = <ast::Plpgsql as BodyLanguage>::parse_text(decoded.text());
        let tree = ast::Plpgsql::cast(SyntaxNode::new_root(green))?;
        Some(Self::CaseInsensitive {
            tree,
            decoded,
            has_errors: !errors.is_empty(),
        })
    }

    fn has_errors(&self) -> bool {
        match self {
            Self::Typed(p) => !p.errors().is_empty(),
            Self::CaseInsensitive { has_errors, .. } => *has_errors,
        }
    }

    fn source_range(&self, range: TextRange) -> TextRange {
        match self {
            Self::Typed(p) => p.source_range(range),
            Self::CaseInsensitive { decoded, .. } => decoded.source_range(range),
        }
    }

    fn block(&self) -> Option<ast::PlpgsqlBlock> {
        match self {
            Self::Typed(p) => p.tree().block(),
            Self::CaseInsensitive { tree, .. } => tree.block(),
        }
    }
}

/// Extract static SQL statements and transaction controls from a PL/pgSQL `DO`
/// block. Returns `None` for non-PL/pgSQL languages (e.g. `plpython3u`, `sql`).
pub(crate) fn extract_do_block(do_node: &ast::Do) -> Option<DoBlockExtraction> {
    let plpgsql = ParsedDoPlpgsql::from_do(do_node)?;
    let mut out = DoBlockExtraction {
        items: Vec::new(),
        has_exception_handler: false,
        has_opaque_plpgsql: false,
    };
    let mut next_scope_id = 1usize;
    extract_plpgsql(
        &plpgsql,
        &|r| r,
        false,
        None,
        &[],
        0,
        &mut next_scope_id,
        &mut out,
    );
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn extract_plpgsql(
    plpgsql: &ParsedDoPlpgsql,
    parent_map: &dyn Fn(TextRange) -> TextRange,
    is_conditional: bool,
    handler_for_scope: Option<usize>,
    exception_scopes: &[usize],
    depth: usize,
    next_scope_id: &mut usize,
    out: &mut DoBlockExtraction,
) {
    if depth > MAX_NESTING_DEPTH {
        out.has_opaque_plpgsql = true;
        return;
    }
    if plpgsql.has_errors() {
        out.has_opaque_plpgsql = true;
    }
    let map_range = |r: TextRange| parent_map(plpgsql.source_range(r));
    let Some(block) = plpgsql.block() else {
        out.has_opaque_plpgsql = true;
        return;
    };
    visit_block(
        &block,
        &map_range,
        is_conditional,
        handler_for_scope,
        exception_scopes,
        depth,
        next_scope_id,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn visit_block(
    block: &ast::PlpgsqlBlock,
    map_range: &dyn Fn(TextRange) -> TextRange,
    is_conditional: bool,
    handler_for_scope: Option<usize>,
    exception_scopes: &[usize],
    depth: usize,
    next_scope_id: &mut usize,
    out: &mut DoBlockExtraction,
) {
    if let Some(declare) = block.declare_section() {
        for decl in declare.decls() {
            match decl {
                ast::PlpgsqlDecl::PlpgsqlVarDecl(var) => {
                    if var.init().is_some() {
                        out.has_opaque_plpgsql = true;
                    }
                }
                ast::PlpgsqlDecl::PlpgsqlCursorDecl(_) => {
                    out.has_opaque_plpgsql = true;
                }
                ast::PlpgsqlDecl::PlpgsqlAliasDecl(_) => {}
            }
        }
    }
    let block_scope_id = block.exception().map(|_| {
        let id = *next_scope_id;
        *next_scope_id += 1;
        id
    });
    if let Some(body) = block.body() {
        let mut body_scopes = exception_scopes.to_vec();
        if let Some(scope_id) = block_scope_id {
            body_scopes.push(scope_id);
        }
        visit_body(
            &body,
            map_range,
            is_conditional,
            handler_for_scope,
            &body_scopes,
            depth,
            next_scope_id,
            out,
        );
    }
    if let Some(exception) = block.exception() {
        let scope_id = block_scope_id.expect("block_scope_id allocated for exception");
        out.has_exception_handler = true;
        out.has_opaque_plpgsql = true;
        for handler in exception.handlers() {
            if let Some(body) = handler.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    Some(scope_id),
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn visit_body(
    body: &ast::PlpgsqlBody,
    map_range: &dyn Fn(TextRange) -> TextRange,
    is_conditional: bool,
    handler_for_scope: Option<usize>,
    exception_scopes: &[usize],
    depth: usize,
    next_scope_id: &mut usize,
    out: &mut DoBlockExtraction,
) {
    for stmt in body.stmts() {
        visit_stmt(
            &stmt,
            map_range,
            is_conditional,
            handler_for_scope,
            exception_scopes,
            depth,
            next_scope_id,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn visit_stmt(
    stmt: &ast::PlpgsqlStmt,
    map_range: &dyn Fn(TextRange) -> TextRange,
    is_conditional: bool,
    handler_for_scope: Option<usize>,
    exception_scopes: &[usize],
    depth: usize,
    next_scope_id: &mut usize,
    out: &mut DoBlockExtraction,
) {
    match stmt {
        ast::PlpgsqlStmt::PlpgsqlBlock(block) => {
            visit_block(
                block,
                map_range,
                is_conditional,
                handler_for_scope,
                exception_scopes,
                depth,
                next_scope_id,
                out,
            );
        }
        ast::PlpgsqlStmt::PlpgsqlExecSqlStmt(exec) => {
            if let Some(sql_stmt) = exec.stmt() {
                out.items.push(ExtractedDoItem {
                    kind: ExtractedDoKind::Stmt(sql_stmt),
                    is_conditional,
                    handler_for_scope,
                    exception_scopes: exception_scopes.to_vec(),
                    source_range: map_range(trimmed_range(exec.syntax())),
                });
            }
        }
        ast::PlpgsqlStmt::PlpgsqlCallStmt(call_stmt) => {
            if let Some(call) = call_stmt.call() {
                out.items.push(ExtractedDoItem {
                    kind: ExtractedDoKind::Stmt(ast::Stmt::Call(call)),
                    is_conditional,
                    handler_for_scope,
                    exception_scopes: exception_scopes.to_vec(),
                    source_range: map_range(trimmed_range(call_stmt.syntax())),
                });
            }
        }
        ast::PlpgsqlStmt::PlpgsqlPerformStmt(perform) => {
            let sql_stmt = perform
                .select()
                .map(ast::Stmt::Select)
                .or_else(|| perform.select_into().map(ast::Stmt::SelectInto))
                .or_else(|| perform.compound_select().map(ast::Stmt::CompoundSelect));
            if let Some(sql_stmt) = sql_stmt {
                out.items.push(ExtractedDoItem {
                    kind: ExtractedDoKind::Stmt(sql_stmt),
                    is_conditional,
                    handler_for_scope,
                    exception_scopes: exception_scopes.to_vec(),
                    source_range: map_range(trimmed_range(perform.syntax())),
                });
            }
        }
        ast::PlpgsqlStmt::PlpgsqlCommitStmt(commit) => {
            out.items.push(ExtractedDoItem {
                kind: ExtractedDoKind::Commit {
                    and_chain: matches!(commit.chain_clause(), Some(ast::ChainClause::AndChain(_))),
                },
                is_conditional,
                handler_for_scope,
                exception_scopes: exception_scopes.to_vec(),
                source_range: map_range(trimmed_range(commit.syntax())),
            });
        }
        ast::PlpgsqlStmt::PlpgsqlRollbackStmt(rollback) => {
            out.items.push(ExtractedDoItem {
                kind: ExtractedDoKind::Rollback {
                    and_chain: matches!(
                        rollback.chain_clause(),
                        Some(ast::ChainClause::AndChain(_))
                    ),
                },
                is_conditional,
                handler_for_scope,
                exception_scopes: exception_scopes.to_vec(),
                source_range: map_range(trimmed_range(rollback.syntax())),
            });
        }
        ast::PlpgsqlStmt::PlpgsqlDoStmt(nested_do) => {
            if let Some(inner_do) = nested_do.do_()
                && let Some(inner_plpgsql) = ParsedDoPlpgsql::from_do(&inner_do)
            {
                extract_plpgsql(
                    &inner_plpgsql,
                    map_range,
                    is_conditional,
                    handler_for_scope,
                    exception_scopes,
                    depth + 1,
                    next_scope_id,
                    out,
                );
            } else {
                out.has_opaque_plpgsql = true;
            }
        }
        ast::PlpgsqlStmt::PlpgsqlDynExecuteStmt(dyn_exec) => {
            if depth < MAX_NESTING_DEPTH
                && let Some(query) = dyn_exec.query()
                && let Some(decoded) = static_string_literal(&query)
            {
                let inner_parse = SourceFile::parse(decoded.text());
                if inner_parse.errors().is_empty() {
                    let inner_map = |r: TextRange| map_range(decoded.source_range(r));
                    for inner_stmt in inner_parse.tree().stmts() {
                        if let ast::Stmt::Do(inner_do) = inner_stmt {
                            if let Some(inner_plpgsql) = ParsedDoPlpgsql::from_do(&inner_do) {
                                extract_plpgsql(
                                    &inner_plpgsql,
                                    &inner_map,
                                    is_conditional,
                                    handler_for_scope,
                                    exception_scopes,
                                    depth + 1,
                                    next_scope_id,
                                    out,
                                );
                            } else {
                                out.has_opaque_plpgsql = true;
                            }
                        } else {
                            let range = inner_map(trimmed_range(inner_stmt.syntax()));
                            out.items.push(ExtractedDoItem {
                                kind: ExtractedDoKind::Stmt(inner_stmt),
                                is_conditional,
                                handler_for_scope,
                                exception_scopes: exception_scopes.to_vec(),
                                source_range: range,
                            });
                        }
                    }
                    return;
                }
            }
            if let Some(query) = dyn_exec.query()
                && let Some(detail) = detect_unsafe_dynamic_execute(&query)
            {
                out.items.push(ExtractedDoItem {
                    kind: ExtractedDoKind::UnsafeDynamicExecute { detail },
                    is_conditional,
                    handler_for_scope,
                    exception_scopes: exception_scopes.to_vec(),
                    source_range: map_range(trimmed_range(dyn_exec.syntax())),
                });
            }
            out.has_opaque_plpgsql = true;
        }
        ast::PlpgsqlStmt::PlpgsqlIfStmt(if_stmt) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = if_stmt.then_body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
            for elsif in if_stmt.elsifs() {
                if let Some(body) = elsif.body() {
                    visit_body(
                        &body,
                        map_range,
                        true,
                        handler_for_scope,
                        exception_scopes,
                        depth,
                        next_scope_id,
                        out,
                    );
                }
            }
            if let Some(body) = if_stmt.else_clause().and_then(|e| e.body()) {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlCaseStmt(case_stmt) => {
            out.has_opaque_plpgsql = true;
            for when in case_stmt.whens() {
                if let Some(body) = when.body() {
                    visit_body(
                        &body,
                        map_range,
                        true,
                        handler_for_scope,
                        exception_scopes,
                        depth,
                        next_scope_id,
                        out,
                    );
                }
            }
            if let Some(body) = case_stmt.else_clause().and_then(|e| e.body()) {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlLoopStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlWhileStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlForIStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlForQueryStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlForCursorStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlForDynStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlForEachStmt(s) => {
            out.has_opaque_plpgsql = true;
            if let Some(body) = s.body() {
                visit_body(
                    &body,
                    map_range,
                    true,
                    handler_for_scope,
                    exception_scopes,
                    depth,
                    next_scope_id,
                    out,
                );
            }
        }
        ast::PlpgsqlStmt::PlpgsqlNullStmt(_) => {}
        ast::PlpgsqlStmt::PlpgsqlReturnStmt(ret) => {
            if ret.expr().is_some() {
                out.has_opaque_plpgsql = true;
            }
        }
        ast::PlpgsqlStmt::PlpgsqlRaiseStmt(raise) => {
            if !is_benign_raise(raise) {
                out.has_opaque_plpgsql = true;
            }
        }
        ast::PlpgsqlStmt::PlpgsqlAssertStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlAssignStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlCloseStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlContinueStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlExitStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlFetchStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlGetDiagStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlMoveStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlOpenStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlReturnNextStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlReturnQueryStmt(_)
        | ast::PlpgsqlStmt::PlpgsqlReturnQueryExecuteStmt(_) => {
            out.has_opaque_plpgsql = true;
        }
    }
}

/// Only a non-exception `RAISE` with a bare string literal message (no format
/// arguments, condition name, or `USING` expressions) is guaranteed side-effect free.
fn is_benign_raise(raise: &ast::PlpgsqlRaiseStmt) -> bool {
    let Some(level) = raise.level() else {
        return false;
    };
    if level.exception_token().is_some() {
        return false;
    }
    raise.condition_name().is_none()
        && raise.message().and_then(|m| m.literal()).is_some()
        && raise.params().next().is_none()
        && raise.using_clause().is_none()
}

fn static_string_literal(expr: &ast::PlpgsqlExpr) -> Option<DecodedText> {
    if expr.from_clause().is_some()
        || expr.where_clause().is_some()
        || expr.group_by_clause().is_some()
        || expr.having_clause().is_some()
        || expr.window_clause().is_some()
        || expr.select_quantifier().is_some()
        || expr.tail_clauses().next().is_some()
    {
        return None;
    }
    let mut targets = expr.target_list()?.targets();
    let target = targets.next()?;
    if targets.next().is_some() || target.as_name().is_some() {
        return None;
    }
    let ast::Expr::Literal(lit) = target.expr()? else {
        return None;
    };
    let is_string = lit.syntax().children_with_tokens().any(|el| {
        el.into_token().is_some_and(|tok| {
            matches!(
                tok.kind(),
                SyntaxKind::STRING
                    | SyntaxKind::ESC_STRING
                    | SyntaxKind::DOLLAR_QUOTED_STRING
                    | SyntaxKind::UNICODE_ESC_STRING
                    | SyntaxKind::NATIONAL_STRING
            )
        })
    });
    if !is_string {
        return None;
    }
    lit.decoded_value()
}

fn format_string_has_percent_s(fmt: &str) -> bool {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'%' {
                i += 1;
                continue;
            }
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'$' | b'-' | b'*'))
            {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b's' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn call_expr_fn_name(call: &ast::CallExpr) -> Option<String> {
    let lhs = call.expr()?;
    let raw = lhs.syntax().text().to_string();
    let trimmed = raw.trim();
    let base = trimmed.rsplit('.').next().unwrap_or(trimmed).trim();
    let unquoted = base.trim_matches('"');
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted.to_ascii_lowercase())
    }
}

fn is_concat_bin_expr(bin: &ast::BinExpr) -> bool {
    matches!(
        bin.op(),
        Some(ast::BinOp::CustomOp(op)) if op.operator_text() == "||"
    )
}

fn detect_unsafe_format_call(call: &ast::CallExpr) -> Option<String> {
    if call_expr_fn_name(call).as_deref() != Some("format") {
        return None;
    }
    let first_arg = call.arg_list()?.args().next()?.expr()?;
    let ast::Expr::Literal(lit) = first_arg else {
        return Some(
            "Dynamic EXECUTE uses format() with a non-literal template string whose placeholders cannot be verified as `%I` or `%L`"
                .to_string(),
        );
    };
    let decoded = lit.decoded_value()?;
    if format_string_has_percent_s(decoded.text()) {
        Some(
            "Dynamic EXECUTE uses format() with unquoted `%s` specifier instead of `%I` or `%L`"
                .to_string(),
        )
    } else {
        None
    }
}

fn expr_is_safe_concat_operand(expr: &ast::Expr) -> bool {
    match expr {
        ast::Expr::Literal(_) => true,
        ast::Expr::ParenExpr(p) => p.expr().is_some_and(|e| expr_is_safe_concat_operand(&e)),
        ast::Expr::CastExpr(c) => c.expr().is_some_and(|e| expr_is_safe_concat_operand(&e)),
        ast::Expr::CallExpr(call) => {
            let Some(name) = call_expr_fn_name(call) else {
                return false;
            };
            match name.as_str() {
                "quote_ident" | "quote_literal" | "quote_nullable" => true,
                "format" => detect_unsafe_format_call(call).is_none(),
                _ => false,
            }
        }
        ast::Expr::BinExpr(bin) if is_concat_bin_expr(bin) => {
            bin.lhs().is_some_and(|e| expr_is_safe_concat_operand(&e))
                && bin.rhs().is_some_and(|e| expr_is_safe_concat_operand(&e))
        }
        _ => false,
    }
}

fn detect_unsafe_in_children(node: &SyntaxNode) -> Option<String> {
    for child in node.children() {
        if let Some(expr) = ast::Expr::cast(child.clone()) {
            if let Some(detail) = detect_unsafe_expr(&expr) {
                return Some(detail);
            }
        } else if let Some(detail) = detect_unsafe_in_children(&child) {
            return Some(detail);
        }
    }
    None
}

fn detect_unsafe_expr(expr: &ast::Expr) -> Option<String> {
    match expr {
        ast::Expr::BinExpr(bin) if is_concat_bin_expr(bin) => {
            if !expr_is_safe_concat_operand(expr) {
                return Some(
                    "Dynamic EXECUTE builds SQL via `||` string concatenation without quote_ident/quote_literal"
                        .to_string(),
                );
            }
            None
        }
        ast::Expr::CallExpr(call) => {
            if let Some(detail) = detect_unsafe_format_call(call) {
                return Some(detail);
            }
            detect_unsafe_in_children(call.syntax())
        }
        _ => detect_unsafe_in_children(expr.syntax()),
    }
}

fn detect_unsafe_dynamic_execute(expr: &ast::PlpgsqlExpr) -> Option<String> {
    let target = expr.target_list()?.targets().next()?;
    let root = target.expr()?;
    detect_unsafe_expr(&root)
}

fn trimmed_range(node: &SyntaxNode) -> TextRange {
    let full = node.text_range();
    let is_code = |tok: &squawk_syntax::SyntaxToken| {
        !matches!(tok.kind(), SyntaxKind::WHITESPACE | SyntaxKind::COMMENT)
    };
    let start = node
        .descendants_with_tokens()
        .filter_map(|el| el.into_token())
        .find(is_code)
        .map(|tok| tok.text_range().start())
        .unwrap_or_else(|| full.start());
    let end = node
        .descendants_with_tokens()
        .filter_map(|el| el.into_token())
        .filter(is_code)
        .last()
        .map(|tok| tok.text_range().end())
        .unwrap_or_else(|| full.end());
    if start <= end {
        TextRange::new(start, end)
    } else {
        full
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_do(sql: &str) -> ast::Do {
        let parsed = SourceFile::parse(sql);
        assert!(parsed.errors().is_empty(), "errors: {:?}", parsed.errors());
        match parsed.tree().stmts().next().expect("expected DO statement") {
            ast::Stmt::Do(do_node) => do_node,
            other => panic!("expected Stmt::Do, got {other:?}"),
        }
    }

    #[test]
    fn e_string_do_block_maps_inner_statement_source_range() {
        let sql = r#"DO E'BEGIN\n  DROP TABLE t;\nEND;';"#;
        let extracted = extract_do_block(&parse_do(sql)).expect("E-string DO body should extract");
        assert_eq!(extracted.items.len(), 1);
        let item = &extracted.items[0];
        assert!(!item.is_conditional);
        let start = usize::from(item.source_range.start());
        let end = usize::from(item.source_range.end());
        assert_eq!(&sql[start..end], "DROP TABLE t;");
    }

    #[test]
    fn static_execute_chains_source_range_through_nested_literal() {
        let sql = "DO $$ BEGIN EXECUTE 'ALTER TABLE t ADD COLUMN c int'; END $$;";
        let extracted = extract_do_block(&parse_do(sql)).expect("DO body should extract");
        assert_eq!(extracted.items.len(), 1);
        assert!(!extracted.has_opaque_plpgsql);
        let start = usize::from(extracted.items[0].source_range.start());
        let end = usize::from(extracted.items[0].source_range.end());
        assert_eq!(&sql[start..end], "ALTER TABLE t ADD COLUMN c int");
    }

    #[test]
    fn dynamic_execute_marks_opaque() {
        let sql = "DO $$ BEGIN EXECUTE format('DROP TABLE %I', 't'); END $$;";
        let extracted = extract_do_block(&parse_do(sql)).expect("DO body should extract");
        assert!(extracted.items.is_empty());
        assert!(extracted.has_opaque_plpgsql);
    }

    #[test]
    fn perform_call_and_chained_commit_extract_cleanly() {
        let sql = "DO $$ BEGIN PERFORM pg_sleep(1); CALL my_proc(); COMMIT AND CHAIN; ROLLBACK AND NO CHAIN; END $$;";
        let extracted = extract_do_block(&parse_do(sql)).expect("DO body should extract");
        assert_eq!(extracted.items.len(), 4);
        assert!(!extracted.has_opaque_plpgsql);
        assert!(matches!(
            extracted.items[0].kind,
            ExtractedDoKind::Stmt(ast::Stmt::Select(_))
        ));
        assert!(matches!(
            extracted.items[1].kind,
            ExtractedDoKind::Stmt(ast::Stmt::Call(_))
        ));
        assert!(matches!(
            extracted.items[2].kind,
            ExtractedDoKind::Commit { and_chain: true }
        ));
        assert!(matches!(
            extracted.items[3].kind,
            ExtractedDoKind::Rollback { and_chain: false }
        ));
    }

    #[test]
    fn raise_benign_vs_opaque_distinction() {
        let benign = extract_do_block(&parse_do("DO $$ BEGIN RAISE NOTICE 'hello'; END $$;"))
            .expect("benign DO");
        assert!(benign.items.is_empty());
        assert!(!benign.has_opaque_plpgsql);

        let with_arg = extract_do_block(&parse_do(
            "DO $$ BEGIN RAISE NOTICE '%', pg_sleep(1); END $$;",
        ))
        .expect("arg DO");
        assert!(with_arg.has_opaque_plpgsql);

        let exception = extract_do_block(&parse_do("DO $$ BEGIN RAISE EXCEPTION 'boom'; END $$;"))
            .expect("exception DO");
        assert!(exception.has_opaque_plpgsql);
    }

    #[test]
    fn non_plpgsql_language_returns_none() {
        let sql = "DO LANGUAGE plpython3u $$ return 1 $$;";
        assert!(extract_do_block(&parse_do(sql)).is_none());
    }

    #[test]
    fn uppercase_quoted_plpgsql_language_extracts_statements() {
        let sql = "DO LANGUAGE 'PLPGSQL' $$ BEGIN DROP TABLE users; END $$;";
        let extracted = extract_do_block(&parse_do(sql)).expect("uppercase quoted PLPGSQL");
        assert_eq!(extracted.items.len(), 1);
        assert!(!extracted.has_opaque_plpgsql);
        let start = usize::from(extracted.items[0].source_range.start());
        let end = usize::from(extracted.items[0].source_range.end());
        assert_eq!(&sql[start..end], "DROP TABLE users;");
    }

    #[test]
    fn nested_do_and_exception_handler_track_flags_and_ranges() {
        let sql = "DO $$ BEGIN BEGIN DO $inner$ BEGIN DROP TABLE t; END $inner$; EXCEPTION WHEN OTHERS THEN NULL; END; END $$;";
        let extracted = extract_do_block(&parse_do(sql)).expect("nested DO");
        assert!(extracted.has_exception_handler);
        assert!(extracted.has_opaque_plpgsql);
        assert_eq!(extracted.items.len(), 1);
        let start = usize::from(extracted.items[0].source_range.start());
        let end = usize::from(extracted.items[0].source_range.end());
        assert_eq!(&sql[start..end], "DROP TABLE t;");
    }
}
