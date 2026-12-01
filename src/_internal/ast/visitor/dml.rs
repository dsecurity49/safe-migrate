use super::AstVisitor;
use crate::_internal::analysis::facts::{
    AggregateBindingFact, AggregateScopeFact, DmlAssignmentFact, DmlConflictActionFact,
    DmlConflictTargetFact, DmlFact, DmlInsertSourceFact, DmlKind, DmlMergeActionFact,
    DmlOnConflictFact, DmlOverridingKind, DmlTargetColumnFact, DmlValueExprFact,
    RoutineRelationReferenceFact, StatementFact,
};
use crate::_internal::ast::identifiers::QualifiedName;
use squawk_syntax::ast::{self, AstNode};
use squawk_syntax::{SyntaxKind, SyntaxNode};
use std::collections::HashSet;

impl AstVisitor {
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

    fn classify_value_expr(expr: &ast::Expr) -> DmlValueExprFact {
        match expr {
            ast::Expr::Literal(lit) => {
                if let Some(tok) = lit.syntax().first_token() {
                    if tok.kind() == SyntaxKind::DEFAULT_KW {
                        return DmlValueExprFact::Default;
                    }
                    if tok.kind() == SyntaxKind::NULL_KW {
                        return DmlValueExprFact::ExplicitNull;
                    }
                }
                DmlValueExprFact::Other
            }
            ast::Expr::ParenExpr(pe) => pe
                .expr()
                .map(|inner| Self::classify_value_expr(&inner))
                .unwrap_or(DmlValueExprFact::Other),
            ast::Expr::CastExpr(ce) => {
                if let Some(inner) = ce.expr()
                    && Self::classify_value_expr(&inner) == DmlValueExprFact::ExplicitNull
                {
                    return DmlValueExprFact::ExplicitNull;
                }
                DmlValueExprFact::Other
            }
            _ => DmlValueExprFact::Other,
        }
    }

    fn classify_set_expr(set_expr: &ast::SetExpr) -> DmlValueExprFact {
        if set_expr.default_token().is_some() {
            return DmlValueExprFact::Default;
        }
        if let Some(expr) = set_expr.expr() {
            return Self::classify_value_expr(&expr);
        }
        DmlValueExprFact::Other
    }

    fn extract_column_target_fact(col_target: &ast::ColumnTarget) -> Option<DmlTargetColumnFact> {
        let name = Self::resolve_ast_identifier(&col_target.name()?);
        Some(DmlTargetColumnFact {
            name,
            has_sub_accessor: col_target.accessors().next().is_some(),
        })
    }

    fn extract_column_target_list_facts(ctl: &ast::ColumnTargetList) -> Vec<DmlTargetColumnFact> {
        ctl.column_targets()
            .filter_map(|ct| Self::extract_column_target_fact(&ct))
            .collect()
    }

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

    fn extract_insert_source_fact(source: Option<ast::InsertSource>) -> DmlInsertSourceFact {
        match source {
            Some(ast::InsertSource::DefaultValues(_)) => DmlInsertSourceFact::DefaultValues,
            Some(ast::InsertSource::SelectVariant(ast::SelectVariant::Values(values))) => {
                Self::extract_values_fact(&values)
            }
            Some(ast::InsertSource::SelectVariant(ast::SelectVariant::Select(sel))) => {
                let (projection_width, first_row_values) = sel
                    .select_clause()
                    .and_then(|sc| sc.target_list())
                    .map(|tl| {
                        let targets: Vec<_> = tl.targets().collect();
                        let has_star = targets.iter().any(|t| {
                            t.star_token().is_some()
                                || t.expr().is_some_and(|e| {
                                    matches!(
                                        e,
                                        ast::Expr::FieldExpr(ref fe) if fe.star_token().is_some()
                                    )
                                })
                        });
                        if !has_star && !targets.is_empty() {
                            let vals =
                                if sel.from_clause().is_none() && sel.where_clause().is_none() {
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
                DmlInsertSourceFact::Select {
                    projection_width,
                    first_row_values,
                }
            }
            _ => DmlInsertSourceFact::Other,
        }
    }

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

    fn expr_is_const_false(expr: Option<ast::Expr>) -> bool {
        let Some(expr) = expr else {
            return false;
        };
        match expr {
            ast::Expr::Literal(lit) => lit
                .syntax()
                .first_token()
                .is_some_and(|t| t.kind() == SyntaxKind::FALSE_KW),
            ast::Expr::ParenExpr(pe) => Self::expr_is_const_false(pe.expr()),
            ast::Expr::BinExpr(be) => {
                let text = be.syntax().text().to_string().replace(' ', "");
                text == "1=0" || text == "0=1"
            }
            _ => false,
        }
    }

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
            let Some(ast::Expr::NameRef(base_name)) = field.base() else {
                continue;
            };
            let Some(qualifier) = base_name
                .syntax()
                .first_token()
                .map(|t| Self::resolve_identifier_token(t.text()))
            else {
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
            }
        }
        if !scope.bindings.is_empty() {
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
                if !scope.unknown && scope.bindings.len() == 1 {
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
                    for (idx, binding) in scope.bindings.iter().enumerate() {
                        let Some(ref b_qname) = binding.relation else {
                            continue;
                        };
                        if idx > 0
                            && b_qname != rel_qname
                            && b_qname.schema.is_none()
                            && cte_names.contains(&b_qname.name.resolve())
                        {
                            continue;
                        }
                        let mapped = binding.map_column(&col_name);
                        let rel_fact = RoutineRelationReferenceFact {
                            relation: b_qname.clone(),
                            column: Some(format!("\0?*{mapped}")),
                        };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                }
            }
        }
    }

    fn extract_predicate_target_columns(
        pred_syntax: &SyntaxNode,
        rel_qname: &QualifiedName,
        scope: &AggregateScopeFact,
        cte_names: &HashSet<String>,
    ) -> Vec<String> {
        let mut refs = Vec::new();
        Self::collect_scoped_dml_expr_columns(pred_syntax, rel_qname, scope, cte_names, &mut refs);
        let mut cols = Vec::new();
        for r in refs {
            if &r.relation != rel_qname {
                continue;
            }
            if let Some(col) = r.column {
                let stripped = col
                    .strip_prefix("\0?*")
                    .or_else(|| col.strip_prefix("\0?~"))
                    .unwrap_or(&col);
                if !stripped.starts_with('\0') && !cols.contains(&stripped.to_string()) {
                    cols.push(stripped.to_string());
                }
            }
        }
        cols
    }

    pub(super) fn extract_insert_dml(insert: &ast::Insert) -> Option<StatementFact> {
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
        let insert_source = Some(Self::extract_insert_source_fact(insert.insert_source()));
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
                    DmlConflictActionFact::DoUpdate {
                        assignments: Self::extract_set_clause_assignments(du.set_clause()),
                        has_where: du.where_clause().is_some(),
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
            has_from_or_using: false,
            predicate_target_columns: Vec::new(),
            referenced_relations,
            multi_table_scope: false,
        }))
    }

    pub(super) fn extract_update_dml(update: &ast::Update) -> Option<StatementFact> {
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
                alias: target_alias,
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
            has_from_or_using: has_from,
            predicate_target_columns,
            referenced_relations,
            multi_table_scope,
        }))
    }

    pub(super) fn extract_delete_dml(delete: &ast::Delete) -> Option<StatementFact> {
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
                alias: target_alias,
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
            has_from_or_using: has_using,
            predicate_target_columns,
            referenced_relations,
            multi_table_scope,
        }))
    }

    pub(super) fn extract_merge_dml(merge: &ast::Merge) -> Option<StatementFact> {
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
            alias: target_alias,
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
        for when_clause in merge.merge_when_clauses() {
            let action_opt = match &when_clause {
                ast::MergeWhenClause::MergeWhenMatched(m) => m.merge_action(),
                ast::MergeWhenClause::MergeWhenNotMatchedSource(ms) => ms.merge_action(),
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

        Some(StatementFact::Dml(DmlFact {
            kind: DmlKind::Merge,
            target: rel_qname,
            only,
            target_is_cte,
            explicit_target_columns: None,
            insert_source: None,
            overriding: None,
            on_conflict: None,
            assignments: Vec::new(),
            merge_actions,
            has_where: true,
            where_is_const_false: false,
            has_from_or_using: true,
            predicate_target_columns,
            referenced_relations,
            multi_table_scope: true,
        }))
    }
}
