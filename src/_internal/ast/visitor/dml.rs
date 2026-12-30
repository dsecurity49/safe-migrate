//! AST extraction for DML statements (`INSERT`, `UPDATE`, `DELETE`, and `MERGE`).
//!
//! Collects target columns, `SET` assignments, `VALUES` row shapes, `ON CONFLICT`
//! clauses, data-modifying `WITH` CTEs, and column references in read expressions.

use super::AstVisitor;
use crate::_internal::analysis::expr_visitor::ExprVisitor;
use crate::_internal::analysis::facts::{
    AggregateBindingFact, AggregateScopeFact, DmlAssignmentFact, DmlConflictActionFact,
    DmlConflictTargetFact, DmlFact, DmlInsertSourceFact, DmlKind, DmlMergeActionFact,
    DmlOnConflictFact, DmlOverridingKind, DmlTargetColumnFact, DmlValueExprFact,
    RoutineRelationReferenceFact, StatementFact,
};
use crate::_internal::ast::identifiers::{Ident, QualifiedName};
use squawk_syntax::SyntaxNode;
use squawk_syntax::ast::{self, AstNode, HasSelectTail};
use std::collections::HashSet;

impl AstVisitor {
    /// Returns true if `node` sits inside a nested subquery or CTE rather than
    /// the outer DML statement being inspected.
    fn has_intermediate_dml_or_select(node: &SyntaxNode, root: &SyntaxNode) -> bool {
        let mut curr = node.parent();
        while let Some(p) = curr {
            if &p == root {
                return false;
            }
            if ast::Select::can_cast(p.kind())
                || ast::ParenSelect::can_cast(p.kind())
                || ast::CompoundSelect::can_cast(p.kind())
                || ast::Update::can_cast(p.kind())
                || ast::Delete::can_cast(p.kind())
                || ast::Insert::can_cast(p.kind())
                || ast::Merge::can_cast(p.kind())
            {
                return true;
            }
            curr = p.parent();
        }
        false
    }

    /// Classify a single inserted or assigned expression (`DEFAULT`, literal `NULL`,
    /// a single-quoted string literal, or an arbitrary expression).
    fn classify_value_expr(expr: &ast::Expr) -> DmlValueExprFact {
        match expr {
            ast::Expr::Literal(lit) => {
                match lit.kind() {
                    Some(ast::LitKind::Default(_)) => return DmlValueExprFact::Default,
                    Some(ast::LitKind::Null(_)) => return DmlValueExprFact::ExplicitNull,
                    _ => {}
                }
                if let Some(decoded) = Self::resolve_string_literal(lit) {
                    return DmlValueExprFact::StringLiteral(decoded);
                }
                DmlValueExprFact::Other
            }
            ast::Expr::ParenExpr(pe) => pe
                .expr()
                .map(|inner| Self::classify_value_expr(&inner))
                .unwrap_or(DmlValueExprFact::Other),
            ast::Expr::CastExpr(ce) => {
                if let Some(inner) = ce.expr() {
                    match Self::classify_value_expr(&inner) {
                        DmlValueExprFact::ExplicitNull => return DmlValueExprFact::ExplicitNull,
                        DmlValueExprFact::StringLiteral(val) => {
                            return DmlValueExprFact::StringLiteral(val);
                        }
                        _ => {}
                    }
                }
                DmlValueExprFact::Other
            }
            _ => DmlValueExprFact::Other,
        }
    }

    /// Classify the right-hand side of a `SET col = ...` assignment.
    fn classify_set_expr(set_expr: &ast::SetExpr) -> DmlValueExprFact {
        if set_expr.default_token().is_some() {
            return DmlValueExprFact::Default;
        }
        if let Some(expr) = set_expr.expr() {
            return Self::classify_value_expr(&expr);
        }
        DmlValueExprFact::Other
    }

    /// Extract a target column name and whether it writes a composite subfield
    /// or array subscript (such as `SET addr.city = 'x'` or `SET tags[1] = 'y'`).
    fn extract_column_target_fact(col_target: &ast::ColumnTarget) -> Option<DmlTargetColumnFact> {
        let name = Self::resolve_ast_identifier(&col_target.name()?);
        Some(DmlTargetColumnFact {
            name,
            has_sub_accessor: col_target.accessors().next().is_some(),
        })
    }

    /// Extract the parenthesized target column list of an `INSERT` or multi-column `SET`.
    fn extract_column_target_list_facts(ctl: &ast::ColumnTargetList) -> Vec<DmlTargetColumnFact> {
        ctl.column_targets()
            .filter_map(|ct| Self::extract_column_target_fact(&ct))
            .collect()
    }

    /// Extract all `SET` assignments from an `UPDATE`, `ON CONFLICT DO UPDATE`, or `MERGE`.
    /// Handles single-column (`SET a = 1`), parenthesized multi-column (`SET (a, b) = (1, 2)`),
    /// and subquery/row-constructor (`SET (a, b) = (SELECT 1, 2)`) forms.
    fn extract_set_clause_assignments(
        set_clause: Option<ast::SetClause>,
    ) -> Vec<DmlAssignmentFact> {
        let Some(set_clause) = set_clause else {
            return Vec::new();
        };
        let Some(set_column_list) = set_clause.set_column_list() else {
            return Vec::new();
        };
        let mut assignments = Vec::new();
        for set_col in set_column_list.set_columns() {
            match set_col {
                ast::SetColumn::SetSingleColumn(single) => {
                    let Some(ct) = single
                        .column_target()
                        .and_then(|c| Self::extract_column_target_fact(&c))
                    else {
                        continue;
                    };
                    let val = single
                        .set_expr()
                        .map(|se| Self::classify_set_expr(&se))
                        .unwrap_or(DmlValueExprFact::Other);
                    assignments.push(DmlAssignmentFact {
                        columns: vec![ct],
                        value_arity: Some(1),
                        values: vec![val],
                    });
                }
                ast::SetColumn::SetMultipleColumns(multi) => {
                    let columns = multi
                        .column_target_list()
                        .map(|ctl| Self::extract_column_target_list_facts(&ctl))
                        .unwrap_or_default();
                    if let Some(sel) = multi.set_expr_list() {
                        let values: Vec<_> = sel
                            .set_exprs()
                            .map(|se| Self::classify_set_expr(&se))
                            .collect();
                        let value_arity = Some(values.len());
                        assignments.push(DmlAssignmentFact {
                            columns,
                            value_arity,
                            values,
                        });
                    } else if let Some(ps) = multi.paren_select() {
                        let value_arity = ps.select().and_then(|s| match s {
                            ast::SelectVariant::Select(sel) => sel
                                .select_clause()
                                .and_then(|sc| sc.target_list())
                                .and_then(|tl| {
                                    let targets: Vec<_> = tl.targets().collect();
                                    let has_star = targets.iter().any(|t| {
                                        t.star_token().is_some()
                                            || t.expr().is_some_and(|e| {
                                                matches!(
                                                    e,
                                                    ast::Expr::FieldExpr(ref fe)
                                                        if fe.star_token().is_some()
                                                )
                                            })
                                    });
                                    (!has_star && !targets.is_empty()).then_some(targets.len())
                                }),
                            _ => None,
                        });
                        assignments.push(DmlAssignmentFact {
                            columns,
                            value_arity,
                            values: Vec::new(),
                        });
                    } else {
                        assignments.push(DmlAssignmentFact {
                            columns,
                            value_arity: None,
                            values: Vec::new(),
                        });
                    }
                }
            }
        }
        assignments
    }

    /// Extract row widths and first-row expression kinds from a `VALUES (...), (...)` clause.
    fn extract_values_fact(values: &ast::Values) -> DmlInsertSourceFact {
        let has_star_expansion = values
            .syntax()
            .descendants()
            .filter_map(ast::FieldExpr::cast)
            .any(|fe| fe.star_token().is_some());
        let mut row_widths = Vec::new();
        let mut rows = Vec::new();
        if let Some(rl) = values.row_list() {
            for r in rl.rows() {
                let row_vals: Vec<_> = r.exprs().map(|e| Self::classify_value_expr(&e)).collect();
                row_widths.push(row_vals.len());
                rows.push(row_vals);
            }
        }
        DmlInsertSourceFact::Values {
            row_widths,
            rows,
            has_star_expansion,
        }
    }

    /// Returns true when a `SELECT` query has a literal `LIMIT 0` or `FETCH FIRST 0 ROWS ONLY`,
    /// meaning it produces zero rows at runtime.
    fn parse_constant_u64_expr(expr: &ast::Expr) -> Option<u64> {
        Self::resolve_u64_expr(expr)
    }

    fn fetch_clause_has_with_ties(fc: &ast::FetchClause) -> bool {
        fc.syntax()
            .descendants_with_tokens()
            .filter_map(|e| e.into_token())
            .any(|t| t.kind() == squawk_syntax::SyntaxKind::TIES_KW)
    }

    fn select_has_distinct(sel: &ast::Select) -> bool {
        sel.select_clause().is_some_and(|sc| {
            sc.syntax()
                .children()
                .any(|n| ast::DistinctClause::can_cast(n.kind()))
                || sc.syntax().children_with_tokens().any(|el| {
                    el.as_token()
                        .is_some_and(|tok| tok.text().eq_ignore_ascii_case("DISTINCT"))
                })
        })
    }

    fn select_has_limit_clause(sel: &ast::Select) -> bool {
        sel.tail_clauses().any(|tail| match tail {
            ast::SelectTailClause::LimitClause(lc) => matches!(
                lc.limit_value(),
                Some(ast::LimitValue::Expr(expr)) if !Self::expr_is_null_literal(&expr)
            ),
            ast::SelectTailClause::FetchClause(_) => true,
            _ => false,
        })
    }

    fn select_variant_constant_limit(variant: &ast::SelectVariant) -> Option<u64> {
        match variant {
            ast::SelectVariant::Select(sel) => Self::select_constant_limit(sel),
            ast::SelectVariant::ParenSelect(ps) => {
                for tail in ps.tail_clauses() {
                    if let Some(n) = Self::tail_clause_constant_limit(&tail) {
                        return Some(n);
                    }
                }
                ps.select()
                    .and_then(|inner| Self::select_variant_constant_limit(&inner))
            }
            ast::SelectVariant::CompoundSelect(cs) => {
                for tail in cs.tail_clauses() {
                    if let Some(n) = Self::tail_clause_constant_limit(&tail) {
                        return Some(n);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn tail_clause_constant_limit(tail: &ast::SelectTailClause) -> Option<u64> {
        match tail {
            ast::SelectTailClause::LimitClause(lc) => {
                if let Some(ast::LimitValue::Expr(expr)) = lc.limit_value() {
                    Self::parse_constant_u64_expr(&expr)
                } else {
                    None
                }
            }
            ast::SelectTailClause::FetchClause(fc) => {
                if !Self::fetch_clause_has_with_ties(fc) {
                    fc.syntax()
                        .children()
                        .find_map(ast::Expr::cast)
                        .and_then(|e| Self::parse_constant_u64_expr(&e))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn select_constant_limit(sel: &ast::Select) -> Option<u64> {
        for tail in sel.tail_clauses() {
            match tail {
                ast::SelectTailClause::LimitClause(lc) => {
                    if let Some(ast::LimitValue::Expr(expr)) = lc.limit_value()
                        && let Some(n) = Self::parse_constant_u64_expr(&expr)
                    {
                        return Some(n);
                    }
                }
                ast::SelectTailClause::FetchClause(fc) => {
                    if !Self::fetch_clause_has_with_ties(&fc)
                        && let Some(n) = fc
                            .syntax()
                            .children()
                            .find_map(ast::Expr::cast)
                            .and_then(|e| Self::parse_constant_u64_expr(&e))
                    {
                        return Some(n);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn select_has_zero_limit(sel: &ast::Select) -> bool {
        for tail in sel.tail_clauses() {
            match tail {
                ast::SelectTailClause::LimitClause(lc) => {
                    if let Some(ast::LimitValue::Expr(expr)) = lc.limit_value()
                        && Self::parse_constant_u64_expr(&expr) == Some(0)
                    {
                        return true;
                    }
                }
                ast::SelectTailClause::FetchClause(fc)
                    if fc
                        .syntax()
                        .children()
                        .find_map(ast::Expr::cast)
                        .is_some_and(|e| Self::parse_constant_u64_expr(&e) == Some(0)) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Returns true when an `OFFSET` clause's expression is not literal `0`.
    fn offset_clause_is_nonzero(oc: &ast::OffsetClause) -> bool {
        oc.syntax()
            .children()
            .find_map(ast::Expr::cast)
            .is_none_or(|e| Self::parse_constant_u64_expr(&e) != Some(0))
    }

    /// Returns true when a `SELECT` query has an `OFFSET` clause whose expression is not literal `0`.
    fn select_has_nonzero_offset(sel: &ast::Select) -> bool {
        for tail in sel.tail_clauses() {
            if let ast::SelectTailClause::OffsetClause(oc) = tail
                && Self::offset_clause_is_nonzero(&oc)
            {
                return true;
            }
        }
        false
    }

    /// Returns true when any `OFFSET` clause inside a DML statement (CTEs, `INSERT ... SELECT`,
    /// `FROM`/`USING`, or `WHERE` subqueries) has a non-zero offset.
    fn syntax_has_nonzero_offset(node: &squawk_syntax::SyntaxNode) -> bool {
        node.descendants()
            .filter_map(ast::OffsetClause::cast)
            .any(|oc| Self::offset_clause_is_nonzero(&oc))
    }

    /// Returns true when a `SELECT` can still emit a summary row on empty input (such as
    /// `SELECT count(*) WHERE false` without a non-empty `GROUP BY`, or `GROUP BY ()` / `ROLLUP` / `CUBE`).
    fn select_may_emit_row_on_empty_input(sel: &ast::Select) -> bool {
        if let Some(gbc) = sel.group_by_clause() {
            fn group_by_has_empty_set(item: &ast::GroupBy) -> bool {
                match item {
                    ast::GroupBy::GroupingRollup(_) | ast::GroupBy::GroupingCube(_) => true,
                    ast::GroupBy::GroupingSets(sets) => {
                        sets.group_bys().any(|inner| group_by_has_empty_set(&inner))
                    }
                    ast::GroupBy::GroupingExpr(ge) => match ge.expr() {
                        None => true,
                        Some(ast::Expr::TupleExpr(t)) => t.exprs().next().is_none(),
                        Some(_) => false,
                    },
                }
            }
            return gbc
                .group_by_list()
                .is_some_and(|list| list.group_bys().any(|item| group_by_has_empty_set(&item)));
        }
        if sel.having_clause().is_some() {
            return true;
        }
        let Some(tl) = sel.select_clause().and_then(|sc| sc.target_list()) else {
            return false;
        };
        for target in tl.targets() {
            for (call, nested) in Self::target_list_calls(&target) {
                if nested || call.over_clause().is_some() {
                    continue;
                }
                if Self::is_pg_catalog_aggregate(&call)
                    || call.filter_clause().is_some()
                    || call.within_clause().is_some()
                    || call.arg_list().is_some_and(|args| {
                        args.star_token().is_some()
                            || args.all_or_distinct().is_some()
                            || args.args().any(|a| a.order_by_clause().is_some())
                    })
                {
                    return true;
                }
                if let Some(callee) = call.expr().and_then(Self::expr_to_qualified_name) {
                    let name = callee.name.resolve();
                    if Self::is_aggregate_name(&name)
                        || !crate::_internal::model::builtin_routine::is_builtin_pg_catalog_routine(
                            &name,
                        )
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn collect_select_variant_sources(
        variant: &ast::SelectVariant,
        cte_names: &HashSet<String>,
        cte_sources: &std::collections::HashMap<String, Vec<QualifiedName>>,
        out: &mut Vec<QualifiedName>,
    ) {
        match variant {
            ast::SelectVariant::Select(sel) => {
                let mut scope = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                if let Some(from) = sel.from_clause() {
                    for item in from.items() {
                        Self::collect_scope_item(&item, &mut scope);
                        fn collect_immediate_selects(
                            node: &squawk_syntax::SyntaxNode,
                            out: &mut Vec<ast::Select>,
                        ) {
                            for child in node.children() {
                                if let Some(sub) = ast::Select::cast(child.clone()) {
                                    out.push(sub);
                                } else {
                                    collect_immediate_selects(&child, out);
                                }
                            }
                        }
                        let mut direct_subs = Vec::new();
                        collect_immediate_selects(item.syntax(), &mut direct_subs);
                        for sub in direct_subs {
                            if sub.syntax() != sel.syntax()
                                && Self::select_constant_limit(&sub).is_none()
                                && sub.where_clause().is_none()
                            {
                                Self::collect_select_variant_sources(
                                    &ast::SelectVariant::Select(sub),
                                    cte_names,
                                    cte_sources,
                                    out,
                                );
                            }
                        }
                    }
                }
                for b in scope.bindings {
                    if let Some(qname) = b.relation {
                        let bare = qname.schema.is_none();
                        let resolved = qname.name.resolve();
                        if bare && cte_names.contains(&resolved) {
                            if let Some(mapped) = cte_sources.get(&resolved) {
                                for m in mapped {
                                    if out.len() < 64 && !out.contains(m) {
                                        out.push(m.clone());
                                    }
                                }
                            }
                        } else if out.len() < 64 && !out.contains(&qname) {
                            out.push(qname);
                        }
                    }
                }
            }
            ast::SelectVariant::CompoundSelect(cs) => {
                if let Some(lhs) = cs.lhs() {
                    Self::collect_select_variant_sources(&lhs, cte_names, cte_sources, out);
                }
                if let Some(rhs) = cs.rhs() {
                    Self::collect_select_variant_sources(&rhs, cte_names, cte_sources, out);
                }
            }
            ast::SelectVariant::ParenSelect(ps) => {
                if let Some(inner) = ps.select() {
                    Self::collect_select_variant_sources(&inner, cte_names, cte_sources, out);
                }
            }
            ast::SelectVariant::Table(tbl) => {
                if let Some(qname) = tbl
                    .relation_name()
                    .and_then(|rn| rn.relation_name_ref())
                    .and_then(|rnr| rnr.path_ref())
                    .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                {
                    let bare = qname.schema.is_none();
                    let resolved = qname.name.resolve();
                    if bare && cte_names.contains(&resolved) {
                        if let Some(mapped) = cte_sources.get(&resolved) {
                            for m in mapped {
                                if out.len() < 64 && !out.contains(m) {
                                    out.push(m.clone());
                                }
                            }
                        }
                    } else if out.len() < 64 && !out.contains(&qname) {
                        out.push(qname);
                    }
                }
            }
            ast::SelectVariant::Values(_) | ast::SelectVariant::SelectInto(_) => {}
        }
    }

    fn collect_cte_unbounded_sources(
        with_clause: Option<ast::WithClause>,
        cte_names: &HashSet<String>,
    ) -> std::collections::HashMap<String, Vec<QualifiedName>> {
        let mut map: std::collections::HashMap<String, Vec<QualifiedName>> =
            std::collections::HashMap::new();
        let Some(wc) = with_clause else {
            return map;
        };
        let is_recursive = wc.recursive_token().is_some();
        let mut seen_ctes: HashSet<String> = HashSet::new();
        for cte in wc.with_tables() {
            let Some(name) = cte.name().map(|n| Self::resolve_ast_identifier(&n)) else {
                continue;
            };
            if is_recursive {
                seen_ctes.insert(name.clone());
            }
            let Some(ast::WithQuery::Select(sel)) = cte.query() else {
                seen_ctes.insert(name);
                continue;
            };
            // Only propagate CTE source relations when the CTE itself has no LIMIT/WHERE/DISTINCT filter.
            if Self::select_has_limit_clause(&sel)
                || sel.where_clause().is_some()
                || sel.group_by_clause().is_some()
                || Self::select_has_distinct(&sel)
                || Self::select_may_emit_row_on_empty_input(&sel)
            {
                seen_ctes.insert(name);
                continue;
            }
            let mut srcs = Vec::new();
            Self::collect_select_variant_sources(
                &ast::SelectVariant::Select(sel),
                &seen_ctes,
                &map,
                &mut srcs,
            );
            let _ = cte_names;
            seen_ctes.insert(name.clone());
            if !srcs.is_empty() {
                map.insert(name, srcs);
            }
        }
        map
    }

    /// Classify the data source of an `INSERT` (`DEFAULT VALUES`, `VALUES`, or a `SELECT`/table query).
    fn extract_insert_source_fact(
        source: Option<ast::InsertSource>,
        with_clause: Option<ast::WithClause>,
        cte_names: &HashSet<String>,
    ) -> DmlInsertSourceFact {
        let cte_sources = Self::collect_cte_unbounded_sources(with_clause, cte_names);
        let source = match source {
            Some(ast::InsertSource::SelectVariant(mut variant)) => {
                while let ast::SelectVariant::ParenSelect(ps) = variant {
                    if ps.limit_clause().is_some()
                        || ps.fetch_clause().is_some()
                        || ps.offset_clause().is_some()
                    {
                        return DmlInsertSourceFact::Other;
                    }
                    let Some(inner) = ps.select() else {
                        return DmlInsertSourceFact::Other;
                    };
                    variant = inner;
                }
                Some(ast::InsertSource::SelectVariant(variant))
            }
            other => other,
        };
        match source {
            Some(ast::InsertSource::DefaultValues(_)) => DmlInsertSourceFact::DefaultValues,
            Some(ast::InsertSource::SelectVariant(ast::SelectVariant::Values(values))) => {
                Self::extract_values_fact(&values)
            }
            Some(ast::InsertSource::SelectVariant(ast::SelectVariant::Select(sel))) => {
                let where_false = sel
                    .where_clause()
                    .is_some_and(|wc| Self::expr_is_const_false(wc.expr()));
                let limit_zero = Self::select_has_zero_limit(&sel);
                let has_nonzero_offset = Self::select_has_nonzero_offset(&sel);
                let emits_on_empty = Self::select_may_emit_row_on_empty_input(&sel);
                let definitely_empty = limit_zero
                    || (where_false && !emits_on_empty)
                    || (has_nonzero_offset
                        && sel.from_clause().is_none()
                        && sel.group_by_clause().is_none());
                let (projection_width, first_row_values) =
                    sel.select_clause()
                        .and_then(|sc| sc.target_list())
                        .map(|tl| {
                            let targets: Vec<_> = tl.targets().collect();
                            let has_star = targets.iter().any(|t| {
                                t.star_token().is_some() || t.expr().is_some_and(|e| {
                                    matches!(
                                        e,
                                        ast::Expr::FieldExpr(ref fe) if fe.star_token().is_some()
                                    )
                                })
                            });
                            if !has_star && !targets.is_empty() {
                                let vals = if !definitely_empty
                                    && !has_nonzero_offset
                                    && sel.from_clause().is_none()
                                    && sel.where_clause().is_none()
                                {
                                    Some(
                                        targets
                                            .iter()
                                            .map(|t| {
                                                t.expr()
                                                    .map(|e| Self::classify_value_expr(&e))
                                                    .unwrap_or(DmlValueExprFact::Other)
                                            })
                                            .collect::<Vec<_>>(),
                                    )
                                } else {
                                    None
                                };
                                (Some(targets.len()), vals)
                            } else {
                                (None, None)
                            }
                        })
                        .unwrap_or((None, None));
                let mut select_scope = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                if let Some(from) = sel.from_clause() {
                    for item in from.items() {
                        Self::collect_scope_item(&item, &mut select_scope);
                    }
                }
                let mut source_relations = Vec::new();
                Self::collect_select_variant_sources(
                    &ast::SelectVariant::Select(sel.clone()),
                    cte_names,
                    &cte_sources,
                    &mut source_relations,
                );
                let single_alias = (select_scope.bindings.len() == 1)
                    .then(|| select_scope.bindings[0].alias.clone());
                let has_where = sel.where_clause().is_some();
                let where_expr_ir = sel.where_clause().and_then(|wc| wc.expr()).map(|e| {
                    let ir = ExprVisitor::convert(e);
                    if let Some(alias) = &single_alias {
                        ir.normalize_target_qualifier(alias)
                    } else {
                        ir
                    }
                });
                let limit = Self::select_constant_limit(&sel);
                let has_distinct = Self::select_has_distinct(&sel);
                let has_join = sel.from_clause().is_some_and(|fc| {
                    fc.items().count() > 1
                        || fc
                            .syntax()
                            .descendants()
                            .any(|n| ast::JoinExpr::can_cast(n.kind()))
                });
                let has_grouping_or_distinct =
                    emits_on_empty || sel.group_by_clause().is_some() || has_distinct || has_join;
                DmlInsertSourceFact::Select {
                    projection_width,
                    first_row_values,
                    definitely_empty,
                    source_relations,
                    has_where,
                    where_expr_ir,
                    limit,
                    has_grouping_or_distinct,
                }
            }
            Some(ast::InsertSource::SelectVariant(variant)) => {
                let mut source_relations = Vec::new();
                Self::collect_select_variant_sources(
                    &variant,
                    cte_names,
                    &cte_sources,
                    &mut source_relations,
                );
                let has_grouping_or_distinct =
                    Self::select_variant_has_grouping_or_distinct(&variant);
                let limit = Self::select_variant_constant_limit(&variant);
                if source_relations.is_empty() {
                    DmlInsertSourceFact::Other
                } else {
                    DmlInsertSourceFact::Select {
                        projection_width: None,
                        first_row_values: None,
                        definitely_empty: false,
                        source_relations,
                        has_where: false,
                        where_expr_ir: None,
                        limit,
                        has_grouping_or_distinct,
                    }
                }
            }
            _ => DmlInsertSourceFact::Other,
        }
    }

    fn select_variant_has_grouping_or_distinct(variant: &ast::SelectVariant) -> bool {
        match variant {
            ast::SelectVariant::CompoundSelect(cs) => {
                let op_deduplicates = !matches!(
                    cs.op(),
                    Some(ast::CompoundOp::Union(u))
                        if matches!(u.all_or_distinct(), Some(ast::AllOrDistinct::All(_)))
                );
                op_deduplicates
                    || cs
                        .lhs()
                        .as_ref()
                        .is_some_and(Self::select_variant_has_grouping_or_distinct)
                    || cs
                        .rhs()
                        .as_ref()
                        .is_some_and(Self::select_variant_has_grouping_or_distinct)
            }
            ast::SelectVariant::ParenSelect(ps) => ps
                .select()
                .as_ref()
                .is_some_and(Self::select_variant_has_grouping_or_distinct),
            ast::SelectVariant::Select(sel) => {
                let has_distinct = Self::select_has_distinct(sel);
                let has_join = sel.from_clause().is_some_and(|fc| {
                    fc.items().count() > 1
                        || fc
                            .syntax()
                            .descendants()
                            .any(|n| ast::JoinExpr::can_cast(n.kind()))
                });
                sel.group_by_clause().is_some() || has_distinct || has_join
            }
            _ => false,
        }
    }

    /// Extract `OVERRIDING SYSTEM VALUE` or `OVERRIDING USER VALUE` on `INSERT`.
    fn extract_overriding_kind(clause: Option<ast::OverridingClause>) -> Option<DmlOverridingKind> {
        match clause {
            Some(ast::OverridingClause::OverridingSystemValue(_)) => {
                Some(DmlOverridingKind::SystemValue)
            }
            Some(ast::OverridingClause::OverridingUserValue(_)) => {
                Some(DmlOverridingKind::UserValue)
            }
            None => None,
        }
    }

    /// Returns true when a `WHERE` predicate is a constant `FALSE` (such as `WHERE FALSE`,
    /// `WHERE NOT TRUE`, or `WHERE 1 = 0`).
    fn expr_is_const_false(expr: Option<ast::Expr>) -> bool {
        let Some(expr) = expr else {
            return false;
        };
        match expr.unparen() {
            ast::Expr::Literal(lit) => lit.bool_value() == Some(false),
            ast::Expr::PrefixExpr(pe) if matches!(pe.op(), Some(ast::PrefixOp::Not(_))) => pe
                .expr()
                .and_then(|inner| inner.unparen().as_literal())
                .is_some_and(|lit| lit.bool_value() == Some(true)),
            ast::Expr::BinExpr(be) => {
                if !matches!(be.op(), Some(ast::BinOp::Eq(_))) {
                    return false;
                }
                let (Some(lhs), Some(rhs)) = (be.lhs(), be.rhs()) else {
                    return false;
                };
                match (Self::resolve_i64_expr(&lhs), Self::resolve_i64_expr(&rhs)) {
                    (Some(a), Some(b)) => a != b,
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// Extract data-modifying CTEs (`WITH cte AS (INSERT/UPDATE/DELETE/MERGE ...)`) in execution order.
    pub(super) fn extract_with_clause_dml_facts(
        with_clause: Option<ast::WithClause>,
    ) -> Vec<DmlFact> {
        let Some(with_clause) = with_clause else {
            return Vec::new();
        };
        let mut facts = Vec::new();
        for wt in with_clause.with_tables() {
            let Some(query) = wt.query() else {
                continue;
            };
            let extracted = match query {
                ast::WithQuery::Insert(ins) => Self::extract_insert_dml(&ins),
                ast::WithQuery::Update(upd) => Self::extract_update_dml(&upd),
                ast::WithQuery::Delete(del) => Self::extract_delete_dml(&del),
                ast::WithQuery::Merge(mrg) => Self::extract_merge_dml(&mrg),
                _ => None,
            };
            if let Some(StatementFact::Dml(mut dml_fact)) = extracted {
                let nested = std::mem::take(&mut dml_fact.cte_dml_facts);
                facts.extend(nested);
                facts.push(dml_fact);
            }
        }
        facts
    }

    /// Collect all column references read inside a DML statement (`WHERE`, `RETURNING`,
    /// `SET` right-hand sides, and `USING`/`FROM` join conditions).
    ///
    /// Encoding used between the visitor, resolver, and state machine:
    /// - `\0@<pos>`: 0-based positional column alias (`FROM s AS src(k)` maps `k` to column `0` of `s`).
    /// - `\0?~<col>`: Unqualified name that matches a CTE or table alias in scope (may be a row reference).
    /// - `\0?*<col>`: Unqualified column when multiple `FROM`/`USING` tables are in scope; the resolver
    ///   groups all candidates sharing `<col>` so the statement succeeds if any table in scope has that column.
    /// - `\0unknown_source`: Sentinel relation emitted when a subquery or CTE is in `FROM`/`USING`, telling
    ///   the state check not to fail on an unqualified column that could come from the subquery.
    pub(super) fn collect_scoped_dml_expr_columns(
        dml_syntax: &SyntaxNode,
        rel_qname: &QualifiedName,
        scope: &AggregateScopeFact,
        cte_names: &HashSet<String>,
        relations: &mut Vec<RoutineRelationReferenceFact>,
    ) {
        let binding_aliases: HashSet<String> =
            scope.bindings.iter().map(|b| b.alias.clone()).collect();
        let mut field_children = HashSet::new();
        let mut callees = HashSet::new();
        for node in dml_syntax.descendants() {
            if Self::has_intermediate_dml_or_select(&node, dml_syntax) {
                continue;
            }
            if let Some(call) = ast::CallExpr::cast(node.clone())
                && let Some(callee) = call.expr()
            {
                callees.insert(callee.syntax().clone());
            }
            if let Some(field) = ast::FieldExpr::cast(node) {
                if let Some(b) = field.base() {
                    field_children.insert(b.syntax().clone());
                }
                if let Some(f) = field.field() {
                    field_children.insert(f.syntax().clone());
                }
            }
        }
        for field in dml_syntax.descendants().filter_map(ast::FieldExpr::cast) {
            if Self::has_intermediate_dml_or_select(field.syntax(), dml_syntax)
                || callees.contains(field.syntax())
            {
                continue;
            }
            let qualifier = match field.base() {
                Some(ast::Expr::NameRef(base_name)) => base_name
                    .syntax()
                    .first_token()
                    .map(|t| Self::resolve_identifier_token(t.text())),
                Some(ast::Expr::FieldExpr(inner_field)) => inner_field
                    .field()
                    .and_then(|f| f.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text())),
                _ => None,
            };
            let Some(qualifier) = qualifier else {
                continue;
            };
            if let Some((idx, binding)) = scope
                .bindings
                .iter()
                .enumerate()
                .find(|(_, b)| b.alias == qualifier)
                && let Some(ref b_qname) = binding.relation
                && !(idx > 0
                    && b_qname != rel_qname
                    && b_qname.schema.is_none()
                    && cte_names.contains(&b_qname.name.resolve()))
                && let Some(col_name) = field
                    .field()
                    .and_then(|f| f.syntax().first_token())
                    .map(|t| binding.map_column(&Self::resolve_identifier_token(t.text())))
            {
                let rel_fact = RoutineRelationReferenceFact {
                    relation: b_qname.clone(),
                    column: Some(col_name),
                };
                if !relations.contains(&rel_fact) {
                    relations.push(rel_fact);
                }
            } else if matches!(field.base(), Some(ast::Expr::NameRef(_)))
                && let Some(ret_clause) = field
                    .syntax()
                    .ancestors()
                    .find_map(ast::ReturningClause::cast)
            {
                let mut old_alias = "old".to_string();
                let mut new_alias = "new".to_string();
                if let Some(opt_list) = ret_clause.returning_option_list() {
                    for opt in opt_list.returning_options() {
                        match opt {
                            ast::ReturningOption::ReturningOld(ro) => {
                                if let Some(tok) = ro.name().and_then(|n| n.syntax().first_token())
                                {
                                    old_alias = Self::resolve_identifier_token(tok.text());
                                }
                            }
                            ast::ReturningOption::ReturningNew(rn) => {
                                if let Some(tok) = rn.name().and_then(|n| n.syntax().first_token())
                                {
                                    new_alias = Self::resolve_identifier_token(tok.text());
                                }
                            }
                        }
                    }
                }
                if (qualifier == old_alias || qualifier == new_alias)
                    && let Some(col_name) = field
                        .field()
                        .and_then(|f| f.syntax().first_token())
                        .map(|t| Self::resolve_identifier_token(t.text()))
                {
                    let rel_fact = RoutineRelationReferenceFact {
                        relation: rel_qname.clone(),
                        column: Some(col_name),
                    };
                    if !relations.contains(&rel_fact) {
                        relations.push(rel_fact);
                    }
                }
            }
        }
        if !scope.bindings.is_empty() {
            let unknown_binding_qname = QualifiedName {
                schema: None,
                name: Ident::new("\0unknown_source", false),
            };
            for name_ref in dml_syntax.descendants().filter_map(ast::NameRef::cast) {
                if Self::has_intermediate_dml_or_select(name_ref.syntax(), dml_syntax)
                    || field_children.contains(name_ref.syntax())
                    || callees.contains(name_ref.syntax())
                    || Self::name_ref_in_non_column_position(&name_ref, dml_syntax)
                {
                    continue;
                }
                let col_name = Self::resolve_name_ref(&name_ref);
                if col_name.starts_with('$')
                    || (!Self::name_ref_is_quoted(&name_ref)
                        && Self::is_sql_special_value_ident(&col_name))
                {
                    continue;
                }
                let is_shadowable =
                    cte_names.contains(&col_name) || binding_aliases.contains(&col_name);
                let effective_unqualified_bindings = scope
                    .bindings
                    .iter()
                    .enumerate()
                    .filter(|(idx, b)| !(*idx > 0 && b.alias == "excluded"))
                    .count();
                if !scope.unknown && effective_unqualified_bindings == 1 {
                    let Some(ref b_qname) = scope.bindings[0].relation else {
                        continue;
                    };
                    if b_qname != rel_qname
                        && b_qname.schema.is_none()
                        && cte_names.contains(&b_qname.name.resolve())
                    {
                        continue;
                    }
                    let mapped = scope.bindings[0].map_column(&col_name);
                    let col_ref = if is_shadowable {
                        format!("\0?~{mapped}")
                    } else {
                        mapped
                    };
                    let rel_fact = RoutineRelationReferenceFact {
                        relation: b_qname.clone(),
                        column: Some(col_ref),
                    };
                    if !relations.contains(&rel_fact) {
                        relations.push(rel_fact);
                    }
                } else {
                    if is_shadowable {
                        continue;
                    }
                    for (idx, binding) in scope.bindings.iter().enumerate() {
                        let Some(ref b_qname) = binding.relation else {
                            let rel_fact = RoutineRelationReferenceFact {
                                relation: unknown_binding_qname.clone(),
                                column: Some(format!("\0?*{col_name}")),
                            };
                            if !relations.contains(&rel_fact) {
                                relations.push(rel_fact);
                            }
                            continue;
                        };
                        if idx > 0
                            && b_qname != rel_qname
                            && b_qname.schema.is_none()
                            && cte_names.contains(&b_qname.name.resolve())
                        {
                            let rel_fact = RoutineRelationReferenceFact {
                                relation: unknown_binding_qname.clone(),
                                column: Some(format!("\0?*{col_name}")),
                            };
                            if !relations.contains(&rel_fact) {
                                relations.push(rel_fact);
                            }
                            continue;
                        }
                        let mapped = binding.map_column(&col_name);
                        let col_expr = if let Some(pos) = mapped.strip_prefix("\0@") {
                            format!("\0?*{idx}:{col_name}\0@{pos}")
                        } else if let Some(offset_rest) = mapped.strip_prefix("\0>") {
                            format!("\0?*{idx}:{col_name}\0>{offset_rest}")
                        } else {
                            format!("\0?*{idx}:{mapped}")
                        };
                        let rel_fact = RoutineRelationReferenceFact {
                            relation: b_qname.clone(),
                            column: Some(col_expr),
                        };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                    if scope.unknown {
                        let rel_fact = RoutineRelationReferenceFact {
                            relation: unknown_binding_qname.clone(),
                            column: Some(format!("\0?*{col_name}")),
                        };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                }
            }
        }
    }

    /// Unwraps parentheses and extracts `(is_qualified_with_target, column_name)` when `expr`
    /// is a simple column reference (`col` or `target_alias.col`).
    fn expr_as_target_or_unqualified_column(
        mut expr: ast::Expr,
        target_binding: &AggregateBindingFact,
    ) -> Option<(bool, String)> {
        while let ast::Expr::ParenExpr(pe) = expr {
            expr = pe.expr()?;
        }
        match expr {
            ast::Expr::FieldExpr(fe) => {
                if fe.star_token().is_some() {
                    return None;
                }
                let ast::Expr::NameRef(base_name) = fe.base()? else {
                    return None;
                };
                let qualifier =
                    Self::resolve_identifier_token(base_name.syntax().first_token()?.text());
                if qualifier != target_binding.alias {
                    return None;
                }
                let field_tok = fe.field()?.syntax().first_token()?;
                let mapped =
                    target_binding.map_column(&Self::resolve_identifier_token(field_tok.text()));
                (!mapped.starts_with('\0')).then_some((true, mapped))
            }
            ast::Expr::NameRef(nr) => {
                let col_name = Self::resolve_name_ref(&nr);
                if col_name.starts_with('$')
                    || (!Self::name_ref_is_quoted(&nr)
                        && Self::is_sql_special_value_ident(&col_name))
                {
                    return None;
                }
                let mapped = target_binding.map_column(&col_name);
                (!mapped.starts_with('\0')).then_some((false, mapped))
            }
            _ => None,
        }
    }

    /// Extract columns of the DML target table that are filtered in the `WHERE` clause.
    /// Used by `unbounded-dml` and `unindexed-dml-scan` to verify that the predicate actually
    /// restricts the target table rather than only a joined `FROM`/`USING` source or a self-equality tautology.
    fn extract_predicate_target_columns(
        pred_syntax: &SyntaxNode,
        rel_qname: &QualifiedName,
        scope: &AggregateScopeFact,
        cte_names: &HashSet<String>,
    ) -> Vec<String> {
        let Some(target_binding) = scope.bindings.first() else {
            return Vec::new();
        };
        let target_alias = &target_binding.alias;
        let single_table_scope = scope.bindings.len() == 1 && !scope.unknown;
        let mut field_children = HashSet::new();
        let mut callees = HashSet::new();
        let mut tautology_nodes = HashSet::new();
        for node in pred_syntax.descendants() {
            if Self::has_intermediate_dml_or_select(&node, pred_syntax) {
                continue;
            }
            if let Some(bin) = ast::BinExpr::cast(node.clone())
                && matches!(
                    bin.op(),
                    Some(ast::BinOp::Eq(_) | ast::BinOp::IsNotDistinctFrom(_))
                )
                && let (Some(lhs), Some(rhs)) = (bin.lhs(), bin.rhs())
                && let (Some((l_qual, l_col)), Some((r_qual, r_col))) = (
                    Self::expr_as_target_or_unqualified_column(lhs, target_binding),
                    Self::expr_as_target_or_unqualified_column(rhs, target_binding),
                )
                && l_col == r_col
                && (single_table_scope || l_qual == r_qual)
            {
                for desc in bin.syntax().descendants() {
                    tautology_nodes.insert(desc);
                }
            }
            if let Some(call) = ast::CallExpr::cast(node.clone())
                && let Some(callee) = call.expr()
            {
                callees.insert(callee.syntax().clone());
            }
            if let Some(field) = ast::FieldExpr::cast(node) {
                if let Some(b) = field.base() {
                    field_children.insert(b.syntax().clone());
                }
                if let Some(f) = field.field() {
                    field_children.insert(f.syntax().clone());
                }
            }
        }

        let mut cols = Vec::new();
        for field in pred_syntax.descendants().filter_map(ast::FieldExpr::cast) {
            if Self::has_intermediate_dml_or_select(field.syntax(), pred_syntax)
                || callees.contains(field.syntax())
                || tautology_nodes.contains(field.syntax())
                || field.star_token().is_some()
            {
                continue;
            }
            let qualifier = match field.base() {
                Some(ast::Expr::NameRef(base_name)) => base_name
                    .syntax()
                    .first_token()
                    .map(|t| Self::resolve_identifier_token(t.text())),
                Some(ast::Expr::FieldExpr(inner_field)) => inner_field
                    .field()
                    .and_then(|f| f.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text())),
                _ => None,
            };
            let Some(qualifier) = qualifier else {
                continue;
            };
            if &qualifier == target_alias
                && let Some(col_name) = field
                    .field()
                    .and_then(|f| f.syntax().first_token())
                    .map(|t| target_binding.map_column(&Self::resolve_identifier_token(t.text())))
                && !col_name.starts_with('\0')
                && !cols.contains(&col_name)
            {
                cols.push(col_name);
            }
        }

        for name_ref in pred_syntax.descendants().filter_map(ast::NameRef::cast) {
            if Self::has_intermediate_dml_or_select(name_ref.syntax(), pred_syntax)
                || field_children.contains(name_ref.syntax())
                || callees.contains(name_ref.syntax())
                || tautology_nodes.contains(name_ref.syntax())
                || Self::name_ref_in_non_column_position(&name_ref, pred_syntax)
            {
                continue;
            }
            let col_name = Self::resolve_name_ref(&name_ref);
            if col_name.starts_with('$')
                || (!Self::name_ref_is_quoted(&name_ref)
                    && Self::is_sql_special_value_ident(&col_name))
            {
                continue;
            }
            let _ = (rel_qname, cte_names);
            let mapped = target_binding.map_column(&col_name);
            if !mapped.starts_with('\0') {
                let entry = if single_table_scope {
                    mapped
                } else {
                    format!("\0?u:{mapped}")
                };
                if !cols.contains(&entry) {
                    cols.push(entry);
                }
            }
        }
        cols
    }

    /// Extract a `DmlFact` from an `INSERT INTO ...` statement, including `ON CONFLICT` clauses.
    pub(super) fn extract_insert_dml(insert: &ast::Insert) -> Option<StatementFact> {
        let cte_dml_facts = Self::extract_with_clause_dml_facts(insert.with_clause());
        let rel_qname = insert
            .relation_name_ref()
            .and_then(|rnr| rnr.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))?;
        let cte_names = Self::visible_cte_names_at(insert.syntax());
        let target_is_cte =
            rel_qname.schema.is_none() && cte_names.contains(&rel_qname.name.resolve());
        let explicit_target_columns = insert
            .column_target_list()
            .map(|ctl| Self::extract_column_target_list_facts(&ctl));
        let insert_source = Some(Self::extract_insert_source_fact(
            insert.insert_source(),
            insert.with_clause(),
            &cte_names,
        ));
        let overriding = Self::extract_overriding_kind(insert.overriding_clause());

        let on_conflict = insert.on_conflict_clause().map(|occ| {
            let target = match occ.conflict_target() {
                None => DmlConflictTargetFact::None,
                Some(ast::ConflictTarget::ConflictOnConstraint(coc)) => {
                    let cname = coc
                        .constraint_name_ref()
                        .and_then(|cnr| cnr.syntax().first_token())
                        .map(|t| Self::resolve_identifier_token(t.text()))
                        .unwrap_or_default();
                    DmlConflictTargetFact::OnConstraint(cname)
                }
                Some(ast::ConflictTarget::ConflictOnIndex(coi)) => {
                    let mut columns = Vec::new();
                    let mut has_expression_items = false;
                    if let Some(list) = coi.conflict_index_item_list() {
                        for item in list.conflict_index_items() {
                            match item.expr() {
                                Some(ast::Expr::NameRef(nr)) => {
                                    columns.push(Self::resolve_name_ref(&nr));
                                }
                                Some(ast::Expr::ParenExpr(pe)) => {
                                    if let Some(ast::Expr::NameRef(nr)) = pe.expr() {
                                        columns.push(Self::resolve_name_ref(&nr));
                                    } else {
                                        has_expression_items = true;
                                    }
                                }
                                _ => {
                                    has_expression_items = true;
                                }
                            }
                        }
                    }
                    DmlConflictTargetFact::OnIndex {
                        columns,
                        has_expression_items,
                        has_where_predicate: coi.where_clause().is_some(),
                    }
                }
            };
            let action = match occ.conflict_action() {
                Some(ast::ConflictAction::ConflictDoUpdateSet(du)) => {
                    let has_where = du.where_clause().is_some();
                    let where_is_const_false = du
                        .where_clause()
                        .is_some_and(|wc| Self::expr_is_const_false(wc.expr()));
                    DmlConflictActionFact::DoUpdate {
                        assignments: Self::extract_set_clause_assignments(du.set_clause()),
                        has_where,
                        where_is_const_false,
                    }
                }
                Some(ast::ConflictAction::ConflictDoSelect(_)) => DmlConflictActionFact::DoSelect,
                _ => DmlConflictActionFact::DoNothing,
            };
            DmlOnConflictFact { target, action }
        });

        let target_alias = insert
            .alias()
            .and_then(|a| a.name())
            .and_then(|n| n.syntax().first_token())
            .map(|t| Self::resolve_identifier_token(t.text()))
            .unwrap_or_else(|| rel_qname.name.resolve());
        let mut bindings = vec![AggregateBindingFact {
            alias: target_alias.clone(),
            relation: Some(rel_qname.clone()),
            column_aliases: Vec::new(),
        }];
        if on_conflict.is_some() && target_alias != "excluded" {
            bindings.push(AggregateBindingFact {
                alias: "excluded".to_string(),
                relation: Some(rel_qname.clone()),
                column_aliases: Vec::new(),
            });
        }
        let scope = AggregateScopeFact {
            bindings,
            unknown: false,
        };
        let mut referenced_relations = Vec::new();
        Self::collect_scoped_dml_expr_columns(
            insert.syntax(),
            &rel_qname,
            &scope,
            &cte_names,
            &mut referenced_relations,
        );

        Some(StatementFact::Dml(DmlFact {
            kind: DmlKind::Insert,
            target: rel_qname,
            only: false,
            target_is_cte,
            explicit_target_columns,
            insert_source,
            overriding,
            on_conflict,
            assignments: Vec::new(),
            merge_actions: Vec::new(),
            has_where: false,
            where_is_const_false: false,
            where_expr_ir: None,
            has_from_or_using: false,
            predicate_target_columns: Vec::new(),
            referenced_relations,
            multi_table_scope: false,
            has_returning: insert.returning_clause().is_some(),
            has_merge_not_matched_by_source: false,
            has_nonzero_offset: Self::syntax_has_nonzero_offset(insert.syntax()),
            cte_dml_facts,
        }))
    }

    /// Extract a `DmlFact` from an `UPDATE ...` statement.
    pub(super) fn extract_update_dml(update: &ast::Update) -> Option<StatementFact> {
        let cte_dml_facts = Self::extract_with_clause_dml_facts(update.with_clause());
        let rn = update.relation_name()?;
        let only = rn.only_token().is_some();
        let rel_qname = rn
            .relation_name_ref()
            .and_then(|rnr| rnr.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))?;
        let cte_names = Self::visible_cte_names_at(update.syntax());
        let target_is_cte =
            rel_qname.schema.is_none() && cte_names.contains(&rel_qname.name.resolve());
        let assignments = Self::extract_set_clause_assignments(update.set_clause());

        let target_alias = update
            .alias()
            .and_then(|a| a.name())
            .and_then(|n| n.syntax().first_token())
            .map(|t| Self::resolve_identifier_token(t.text()))
            .unwrap_or_else(|| rel_qname.name.resolve());
        let mut scope = AggregateScopeFact {
            bindings: vec![AggregateBindingFact {
                alias: target_alias.clone(),
                relation: Some(rel_qname.clone()),
                column_aliases: Vec::new(),
            }],
            unknown: false,
        };
        let has_from = update.from_clause().is_some();
        if let Some(from) = update.from_clause() {
            for item in from.items() {
                Self::collect_scope_item(&item, &mut scope);
            }
        }
        let multi_table_scope = scope.bindings.len() > 1 || scope.unknown;
        let mut referenced_relations = Vec::new();
        let mut seen_aliases = HashSet::new();
        for b in &scope.bindings {
            if !b.alias.is_empty() && !seen_aliases.insert(b.alias.clone()) {
                referenced_relations.push(RoutineRelationReferenceFact {
                    relation: rel_qname.clone(),
                    column: Some(format!("\0dup_alias:{}", b.alias)),
                });
            }
        }
        Self::collect_scoped_dml_expr_columns(
            update.syntax(),
            &rel_qname,
            &scope,
            &cte_names,
            &mut referenced_relations,
        );

        let where_node = update.where_clause_or_current_of();
        let has_where = where_node.is_some();
        let where_is_const_false = match &where_node {
            Some(ast::WhereClauseOrCurrentOf::WhereClause(wc)) => {
                Self::expr_is_const_false(wc.expr())
            }
            _ => false,
        };
        let where_expr_ir = match &where_node {
            Some(ast::WhereClauseOrCurrentOf::WhereClause(wc)) => wc
                .expr()
                .map(ExprVisitor::convert)
                .map(|ir| ir.normalize_target_qualifier(&target_alias)),
            _ => None,
        };
        let mut predicate_target_columns = Vec::new();
        if let Some(wn) = &where_node {
            for col in
                Self::extract_predicate_target_columns(wn.syntax(), &rel_qname, &scope, &cte_names)
            {
                if !predicate_target_columns.contains(&col) {
                    predicate_target_columns.push(col);
                }
            }
        }
        if let Some(from) = update.from_clause() {
            for col in Self::extract_predicate_target_columns(
                from.syntax(),
                &rel_qname,
                &scope,
                &cte_names,
            ) {
                if !predicate_target_columns.contains(&col) {
                    predicate_target_columns.push(col);
                }
            }
        }

        Some(StatementFact::Dml(DmlFact {
            kind: DmlKind::Update,
            target: rel_qname,
            only,
            target_is_cte,
            explicit_target_columns: None,
            insert_source: None,
            overriding: None,
            on_conflict: None,
            assignments,
            merge_actions: Vec::new(),
            has_where,
            where_is_const_false,
            where_expr_ir,
            has_from_or_using: has_from,
            predicate_target_columns,
            referenced_relations,
            multi_table_scope,
            has_returning: update.returning_clause().is_some(),
            has_merge_not_matched_by_source: false,
            has_nonzero_offset: Self::syntax_has_nonzero_offset(update.syntax()),
            cte_dml_facts,
        }))
    }

    /// Extract a `DmlFact` from a `DELETE FROM ...` statement.
    pub(super) fn extract_delete_dml(delete: &ast::Delete) -> Option<StatementFact> {
        let cte_dml_facts = Self::extract_with_clause_dml_facts(delete.with_clause());
        let rn = delete.relation_name()?;
        let only = rn.only_token().is_some();
        let rel_qname = rn
            .relation_name_ref()
            .and_then(|rnr| rnr.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))?;
        let cte_names = Self::visible_cte_names_at(delete.syntax());
        let target_is_cte =
            rel_qname.schema.is_none() && cte_names.contains(&rel_qname.name.resolve());

        let target_alias = delete
            .alias()
            .and_then(|a| a.name())
            .and_then(|n| n.syntax().first_token())
            .map(|t| Self::resolve_identifier_token(t.text()))
            .unwrap_or_else(|| rel_qname.name.resolve());
        let mut scope = AggregateScopeFact {
            bindings: vec![AggregateBindingFact {
                alias: target_alias.clone(),
                relation: Some(rel_qname.clone()),
                column_aliases: Vec::new(),
            }],
            unknown: false,
        };
        let has_using = delete.using_clause().is_some();
        if let Some(using) = delete.using_clause() {
            for item in using.items() {
                Self::collect_scope_item(&item, &mut scope);
            }
        }
        let multi_table_scope = scope.bindings.len() > 1 || scope.unknown;
        let mut referenced_relations = Vec::new();
        let mut seen_aliases = HashSet::new();
        for b in &scope.bindings {
            if !b.alias.is_empty() && !seen_aliases.insert(b.alias.clone()) {
                referenced_relations.push(RoutineRelationReferenceFact {
                    relation: rel_qname.clone(),
                    column: Some(format!("\0dup_alias:{}", b.alias)),
                });
            }
        }
        Self::collect_scoped_dml_expr_columns(
            delete.syntax(),
            &rel_qname,
            &scope,
            &cte_names,
            &mut referenced_relations,
        );

        let where_node = delete.where_clause_or_current_of();
        let has_where = where_node.is_some();
        let where_is_const_false = match &where_node {
            Some(ast::WhereClauseOrCurrentOf::WhereClause(wc)) => {
                Self::expr_is_const_false(wc.expr())
            }
            _ => false,
        };
        let where_expr_ir = match &where_node {
            Some(ast::WhereClauseOrCurrentOf::WhereClause(wc)) => wc
                .expr()
                .map(ExprVisitor::convert)
                .map(|ir| ir.normalize_target_qualifier(&target_alias)),
            _ => None,
        };
        let mut predicate_target_columns = Vec::new();
        if let Some(wn) = &where_node {
            for col in
                Self::extract_predicate_target_columns(wn.syntax(), &rel_qname, &scope, &cte_names)
            {
                if !predicate_target_columns.contains(&col) {
                    predicate_target_columns.push(col);
                }
            }
        }
        if let Some(using) = delete.using_clause() {
            for col in Self::extract_predicate_target_columns(
                using.syntax(),
                &rel_qname,
                &scope,
                &cte_names,
            ) {
                if !predicate_target_columns.contains(&col) {
                    predicate_target_columns.push(col);
                }
            }
        }

        Some(StatementFact::Dml(DmlFact {
            kind: DmlKind::Delete,
            target: rel_qname,
            only,
            target_is_cte,
            explicit_target_columns: None,
            insert_source: None,
            overriding: None,
            on_conflict: None,
            assignments: Vec::new(),
            merge_actions: Vec::new(),
            has_where,
            where_is_const_false,
            where_expr_ir,
            has_from_or_using: has_using,
            predicate_target_columns,
            referenced_relations,
            multi_table_scope,
            has_returning: delete.returning_clause().is_some(),
            has_merge_not_matched_by_source: false,
            has_nonzero_offset: Self::syntax_has_nonzero_offset(delete.syntax()),
            cte_dml_facts,
        }))
    }

    /// Extract the `USING` source of a `MERGE INTO` statement as a [`DmlInsertSourceFact`]
    /// so `UnboundedDmlRule` can size bulk merges against source and target row counts.
    fn extract_merge_using_source_fact(
        item: &ast::FromListItem,
        with_clause: Option<ast::WithClause>,
        cte_names: &HashSet<String>,
    ) -> Option<DmlInsertSourceFact> {
        let cte_sources = Self::collect_cte_unbounded_sources(with_clause.clone(), cte_names);
        match item {
            ast::FromListItem::FromItem(ast::FromItem::RelationFromItem(rel)) => {
                let qn = rel
                    .relation_name_ref()
                    .and_then(|n| n.path_ref())
                    .and_then(|p| Self::path_ref_to_qualified_name(&p))?;
                let source_relations =
                    if qn.schema.is_none() && cte_names.contains(&qn.name.resolve()) {
                        cte_sources
                            .get(&qn.name.resolve())
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        vec![qn]
                    };
                if source_relations.is_empty() {
                    return None;
                }
                Some(DmlInsertSourceFact::Select {
                    definitely_empty: false,
                    projection_width: None,
                    first_row_values: None,
                    source_relations,
                    has_where: false,
                    where_expr_ir: None,
                    limit: None,
                    has_grouping_or_distinct: false,
                })
            }
            ast::FromListItem::FromItem(ast::FromItem::ParenFromItem(paren)) => {
                let sv = paren
                    .syntax()
                    .children()
                    .find_map(ast::SelectVariant::cast)?;
                Some(Self::extract_insert_source_fact(
                    Some(ast::InsertSource::SelectVariant(sv)),
                    with_clause,
                    cte_names,
                ))
            }
            _ => None,
        }
    }

    /// Extract a `DmlFact` from a `MERGE INTO ...` statement, collecting all `WHEN` branch actions.
    pub(super) fn extract_merge_dml(merge: &ast::Merge) -> Option<StatementFact> {
        let cte_dml_facts = Self::extract_with_clause_dml_facts(merge.with_clause());
        let trn = merge.table_relation_name()?;
        let only = trn.only_token().is_some();
        let rel_qname = trn
            .table_name_ref()
            .and_then(|tnr| tnr.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))?;
        let cte_names = Self::visible_cte_names_at(merge.syntax());
        let target_is_cte =
            rel_qname.schema.is_none() && cte_names.contains(&rel_qname.name.resolve());

        let target_alias = merge
            .alias()
            .and_then(|a| a.name())
            .and_then(|n| n.syntax().first_token())
            .map(|t| Self::resolve_identifier_token(t.text()))
            .unwrap_or_else(|| rel_qname.name.resolve());
        let target_binding = AggregateBindingFact {
            alias: target_alias.clone(),
            relation: Some(rel_qname.clone()),
            column_aliases: Vec::new(),
        };
        let target_only_scope = AggregateScopeFact {
            bindings: vec![target_binding.clone()],
            unknown: false,
        };
        let mut source_only_scope = AggregateScopeFact {
            bindings: Vec::new(),
            unknown: false,
        };
        if let Some(item) = merge.using_on_clause().and_then(|u| u.from_list_item()) {
            Self::collect_scope_item(&item, &mut source_only_scope);
        }
        let mut both_bindings = vec![target_binding];
        both_bindings.extend(source_only_scope.bindings.clone());
        let both_scope = AggregateScopeFact {
            bindings: both_bindings,
            unknown: source_only_scope.unknown,
        };

        let mut merge_actions = Vec::new();
        let mut has_merge_not_matched_by_source = false;
        for when_clause in merge.merge_when_clauses() {
            let action_opt = match &when_clause {
                ast::MergeWhenClause::MergeWhenMatched(m) => m.merge_action(),
                ast::MergeWhenClause::MergeWhenNotMatchedSource(ms) => {
                    has_merge_not_matched_by_source = true;
                    ms.merge_action()
                }
                ast::MergeWhenClause::MergeWhenNotMatchedTarget(mt) => mt.merge_action(),
            };
            if let Some(action) = action_opt {
                match action {
                    ast::MergeAction::MergeUpdate(mu) => {
                        merge_actions.push(DmlMergeActionFact::Update {
                            assignments: Self::extract_set_clause_assignments(mu.set_clause()),
                        });
                    }
                    ast::MergeAction::MergeDelete(_) => {
                        merge_actions.push(DmlMergeActionFact::Delete);
                    }
                    ast::MergeAction::MergeInsert(mi) => {
                        let explicit_target_columns = mi
                            .column_target_list()
                            .map(|ctl| Self::extract_column_target_list_facts(&ctl));
                        let source = if mi.default_values().is_some() {
                            DmlInsertSourceFact::DefaultValues
                        } else if let Some(values) = mi.values() {
                            Self::extract_values_fact(&values)
                        } else {
                            DmlInsertSourceFact::Other
                        };
                        let overriding = Self::extract_overriding_kind(mi.overriding_clause());
                        merge_actions.push(DmlMergeActionFact::Insert {
                            explicit_target_columns,
                            source,
                            overriding,
                        });
                    }
                    ast::MergeAction::MergeDoNothing(_) => {
                        merge_actions.push(DmlMergeActionFact::DoNothing);
                    }
                }
            }
        }

        let mut referenced_relations = Vec::new();
        for (clause_syn, clause_scope) in merge
            .using_on_clause()
            .and_then(|u| u.on_clause())
            .map(|c| (c.syntax().clone(), &both_scope))
            .into_iter()
            .chain(
                merge
                    .returning_clause()
                    .map(|c| (c.syntax().clone(), &both_scope)),
            )
            .chain(merge.merge_when_clauses().map(|w| match w {
                ast::MergeWhenClause::MergeWhenMatched(m) => (m.syntax().clone(), &both_scope),
                ast::MergeWhenClause::MergeWhenNotMatchedSource(ms) => {
                    (ms.syntax().clone(), &target_only_scope)
                }
                ast::MergeWhenClause::MergeWhenNotMatchedTarget(mt) => {
                    (mt.syntax().clone(), &source_only_scope)
                }
            }))
        {
            Self::collect_scoped_dml_expr_columns(
                &clause_syn,
                &rel_qname,
                clause_scope,
                &cte_names,
                &mut referenced_relations,
            );
        }

        let predicate_target_columns = merge
            .using_on_clause()
            .and_then(|u| u.on_clause())
            .map(|on_c| {
                Self::extract_predicate_target_columns(
                    on_c.syntax(),
                    &rel_qname,
                    &both_scope,
                    &cte_names,
                )
            })
            .unwrap_or_default();

        let merge_source = merge
            .using_on_clause()
            .and_then(|u| u.from_list_item())
            .and_then(|item| {
                Self::extract_merge_using_source_fact(&item, merge.with_clause(), &cte_names)
            });

        let on_expr = merge
            .using_on_clause()
            .and_then(|u| u.on_clause())
            .and_then(|on_c| on_c.expr());
        let where_is_const_false = Self::expr_is_const_false(on_expr.clone());
        let where_expr_ir = on_expr
            .map(ExprVisitor::convert)
            .map(|ir| ir.normalize_target_qualifier(&target_alias));

        Some(StatementFact::Dml(DmlFact {
            kind: DmlKind::Merge,
            target: rel_qname,
            only,
            target_is_cte,
            explicit_target_columns: None,
            insert_source: merge_source,
            overriding: None,
            on_conflict: None,
            assignments: Vec::new(),
            merge_actions,
            has_where: true,
            where_is_const_false,
            where_expr_ir,
            has_from_or_using: true,
            predicate_target_columns,
            referenced_relations,
            multi_table_scope: true,
            has_returning: merge.returning_clause().is_some(),
            has_merge_not_matched_by_source,
            has_nonzero_offset: Self::syntax_has_nonzero_offset(merge.syntax()),
            cte_dml_facts,
        }))
    }
}
