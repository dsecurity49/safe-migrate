use super::*;

impl AstVisitor {
    pub(super) fn extract_param(
        param: &squawk_syntax::ast::Param,
    ) -> crate::_internal::analysis::facts::ParamFact {
        crate::_internal::analysis::facts::ParamFact {
            mode: match param.mode() {
                Some(ast::ParamMode::ParamVariadic(_)) => {
                    crate::_internal::analysis::facts::ParamModeFact::Variadic
                }
                Some(ast::ParamMode::ParamInOut(_)) => {
                    crate::_internal::analysis::facts::ParamModeFact::InOut
                }
                Some(ast::ParamMode::ParamOut(_)) => {
                    crate::_internal::analysis::facts::ParamModeFact::Out
                }
                _ => crate::_internal::analysis::facts::ParamModeFact::In,
            },
            name: param
                .name()
                .and_then(|n| n.syntax().first_token())
                .map(|t| Self::resolve_identifier_token(t.text())),
            ty: param
                .func_type()
                .map(|t| t.syntax().text().to_string())
                .unwrap_or_else(|| "unknown".into()),
            default: param.param_default().and_then(|pd| {
                pd.expr()
                    .map(crate::_internal::analysis::expr_visitor::ExprVisitor::convert)
            }),
        }
    }

    pub(super) fn extract_ret_type(
        ret: &squawk_syntax::ast::RetType,
    ) -> crate::_internal::analysis::facts::RetTypeFact {
        if let Some(tal) = ret.return_table_arg_list() {
            let cols = tal
                .args()
                .filter_map(|column| {
                    Some(ColumnFact {
                        name: Self::resolve_ast_identifier(&column.name()?),
                        ty: column.func_type().map(|ty| ty.syntax().text().to_string()),
                        not_null: false,
                        is_primary_key: false,
                        primary_key_constraint_name: None,
                        is_unique: false,
                        unique_constraint_name: None,
                        default: None,
                        generation: crate::_internal::analysis::facts::ColumnGeneration::Ordinary,
                        identity_sequence: None,
                        generated_expr: None,
                        generated_expr_sql: None,
                    })
                })
                .collect();
            crate::_internal::analysis::facts::RetTypeFact::Table(cols)
        } else {
            // `FuncType` wraps `Type`, and `SETOF` sits on the inner
            // `PathType`, so the flag has to be read from the parse tree
            // rather than recovered from the rendered text. The type is kept
            // without the keyword, matching `pg_proc.prorettype`.
            match ret.func_type() {
                Some(func_type) => {
                    let setof_token = match &func_type {
                        ast::FuncType::Type(ast::Type::PathType(path_type)) => {
                            path_type.setof_token()
                        }
                        _ => None,
                    };
                    let text = func_type.syntax().text().to_string();
                    let ty = match &setof_token {
                        Some(token) => text[token.text().len()..].trim_start().to_string(),
                        None => text,
                    };
                    crate::_internal::analysis::facts::RetTypeFact::Scalar {
                        ty,
                        setof: setof_token.is_some(),
                    }
                }
                None => crate::_internal::analysis::facts::RetTypeFact::Scalar {
                    ty: "unknown".to_string(),
                    setof: false,
                },
            }
        }
    }

    pub(super) fn extract_func_option(
        opt: &squawk_syntax::ast::FuncOption,
    ) -> crate::_internal::analysis::facts::FuncOptionFact {
        match opt {
            ast::FuncOption::LanguageFuncOption(f) => {
                crate::_internal::analysis::facts::FuncOptionFact::Language(
                    f.language_name()
                        .map(|language| language.name.to_string())
                        .unwrap_or_default(),
                )
            }
            ast::FuncOption::VolatilityFuncOption(f) => {
                let vol = match f {
                    ast::VolatilityFuncOption::Immutable(_) => {
                        crate::_internal::analysis::facts::VolatilityKind::Immutable
                    }
                    ast::VolatilityFuncOption::Stable(_) => {
                        crate::_internal::analysis::facts::VolatilityKind::Stable
                    }
                    ast::VolatilityFuncOption::Volatile(_) => {
                        crate::_internal::analysis::facts::VolatilityKind::Volatile
                    }
                };
                crate::_internal::analysis::facts::FuncOptionFact::Volatility(vol)
            }
            ast::FuncOption::SecurityInvokerFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Security(
                    crate::_internal::analysis::facts::SecurityKind::Invoker,
                )
            }
            ast::FuncOption::SecurityDefinerFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Security(
                    crate::_internal::analysis::facts::SecurityKind::Definer,
                )
            }
            ast::FuncOption::StrictFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Strict(
                    crate::_internal::analysis::facts::StrictKind::Strict,
                )
            }
            ast::FuncOption::CalledOnNullInputFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Strict(
                    crate::_internal::analysis::facts::StrictKind::CalledOnNull,
                )
            }
            ast::FuncOption::ReturnsNullOnNullInputFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Strict(
                    crate::_internal::analysis::facts::StrictKind::ReturnsNullOnNull,
                )
            }
            ast::FuncOption::LeakproofFuncOption(f) => {
                let is_leakproof = f.leakproof_token().is_some();
                crate::_internal::analysis::facts::FuncOptionFact::Leakproof(is_leakproof)
            }
            ast::FuncOption::NotLeakproofFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Leakproof(false)
            }
            ast::FuncOption::ParallelFuncOption(f) => {
                crate::_internal::analysis::facts::FuncOptionFact::Parallel(
                    f.ident_token()
                        .map(|token| Self::resolve_identifier_token(token.text()))
                        .unwrap_or_default(),
                )
            }
            ast::FuncOption::CostFuncOption(f) => {
                let value = f
                    .literal()
                    .map(|l| l.syntax().text().to_string())
                    .or_else(|| {
                        f.syntax()
                            .children()
                            .find_map(ast::PrefixExpr::cast)
                            .map(|pe| pe.syntax().text().to_string())
                    })
                    .and_then(|raw| raw.replace([' ', '\t', '\n'], "").parse::<f64>().ok());
                crate::_internal::analysis::facts::FuncOptionFact::Cost(value)
            }
            ast::FuncOption::RowsFuncOption(f) => {
                let value = f
                    .literal()
                    .map(|l| l.syntax().text().to_string())
                    .or_else(|| {
                        f.syntax()
                            .children()
                            .find_map(ast::PrefixExpr::cast)
                            .map(|pe| pe.syntax().text().to_string())
                    })
                    .and_then(|raw| raw.replace([' ', '\t', '\n'], "").parse::<f64>().ok());
                crate::_internal::analysis::facts::FuncOptionFact::Rows(value)
            }
            ast::FuncOption::SetFuncOption(f) => {
                let name = f
                    .set_config_param()
                    .and_then(|scp| scp.config_parameter_ref())
                    .and_then(|cpr| cpr.path_ref())
                    .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    .map(|qn| match qn.schema {
                        Some(schema) => format!("{}.{}", schema.resolve(), qn.name.resolve()),
                        None => qn.name.resolve(),
                    })
                    .unwrap_or_default();
                let mut value = None;
                let mut from_current_or_default = false;
                if let Some(scp) = f.set_config_param() {
                    match scp.config_assignment() {
                        Some(ast::ConfigAssignment::FromCurrent(_)) => {
                            from_current_or_default = true;
                        }
                        Some(ast::ConfigAssignment::ToConfigValue(assignment))
                            if assignment.default_token().is_some() =>
                        {
                            from_current_or_default = true;
                        }
                        Some(ast::ConfigAssignment::ToConfigValue(assignment)) => {
                            let vals: Vec<String> = assignment
                                .config_values()
                                .filter_map(|v| match v {
                                    ast::ConfigValue::ConfigValueName(n) => n
                                        .syntax()
                                        .first_token()
                                        .map(|t| Self::resolve_identifier_token(t.text())),
                                    ast::ConfigValue::Literal(lit) => {
                                        if let Some(s) = Self::resolve_string_literal(&lit) {
                                            if matches!(
                                                name.to_ascii_lowercase().as_str(),
                                                "work_mem"
                                                    | "maintenance_work_mem"
                                                    | "temp_buffers"
                                            ) {
                                                Some(format!("'{s}'"))
                                            } else {
                                                Some(s)
                                            }
                                        } else {
                                            Some(lit.syntax().text().to_string())
                                        }
                                    }
                                    ast::ConfigValue::PrefixExpr(pe) => {
                                        Some(pe.syntax().text().to_string())
                                    }
                                })
                                .collect();
                            if !vals.is_empty() {
                                value = Some(vals.join(", "));
                            }
                        }
                        None => {}
                    }
                }
                crate::_internal::analysis::facts::FuncOptionFact::Set {
                    name,
                    value,
                    from_current_or_default,
                }
            }
            ast::FuncOption::ResetFuncOption(f) => {
                let target = if f.all_token().is_some() {
                    "all".to_string()
                } else {
                    f.config_parameter_ref()
                        .and_then(|cpr| cpr.path_ref())
                        .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                        .map(|qn| match qn.schema {
                            Some(schema) => format!("{}.{}", schema.resolve(), qn.name.resolve()),
                            None => qn.name.resolve(),
                        })
                        .unwrap_or_default()
                };
                crate::_internal::analysis::facts::FuncOptionFact::Reset(target)
            }
            ast::FuncOption::AsFuncOption(f) => {
                let (definition, obj_file, link_symbol) = match f.as_func_target() {
                    Some(ast::AsFuncTarget::AsDefinition(definition)) => (
                        definition
                            .literal()
                            .and_then(|literal| Self::resolve_string_literal(&literal)),
                        None,
                        None,
                    ),
                    Some(ast::AsFuncTarget::AsObjFile(obj_file)) => (
                        None,
                        obj_file
                            .obj_file()
                            .and_then(|literal| Self::resolve_string_literal(&literal)),
                        obj_file
                            .link_symbol()
                            .and_then(|literal| Self::resolve_string_literal(&literal)),
                    ),
                    None => (None, None, None),
                };
                crate::_internal::analysis::facts::FuncOptionFact::As {
                    definition,
                    obj_file,
                    link_symbol,
                }
            }
            ast::FuncOption::TransformFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Transform
            }
            ast::FuncOption::WindowFuncOption(_) => {
                crate::_internal::analysis::facts::FuncOptionFact::Window
            }
            ast::FuncOption::SupportFuncOption(f) => {
                let support_fn = f
                    .function_name_ref()
                    .and_then(|fnr| fnr.path_ref())
                    .and_then(|pr| Self::path_ref_to_qualified_name(&pr));
                crate::_internal::analysis::facts::FuncOptionFact::Support(support_fn)
            }
        }
    }

    pub(super) fn is_sql_special_value_ident(name: &str) -> bool {
        matches!(
            name,
            "current_user"
                | "session_user"
                | "current_role"
                | "user"
                | "current_catalog"
                | "current_schema"
                | "current_date"
                | "current_time"
                | "current_timestamp"
                | "localtime"
                | "localtimestamp"
                | "null"
                | "true"
                | "false"
        ) || (name.starts_with('$') && name[1..].chars().all(|c| c.is_ascii_digit()))
    }

    pub(super) fn name_ref_in_non_column_position(
        name_ref: &ast::NameRef,
        root: &squawk_syntax::SyntaxNode,
    ) -> bool {
        for ancestor in name_ref.syntax().ancestors() {
            if &ancestor == root {
                break;
            }
            if ast::FromClause::can_cast(ancestor.kind())
                || ast::Type::can_cast(ancestor.kind())
                || ast::FuncType::can_cast(ancestor.kind())
                || ast::TableArgList::can_cast(ancestor.kind())
                || ast::WithTable::can_cast(ancestor.kind())
                || ast::ColumnTarget::can_cast(ancestor.kind())
                || ast::RelationNameRef::can_cast(ancestor.kind())
                || ast::TableNameRef::can_cast(ancestor.kind())
            {
                return true;
            }
        }
        false
    }

    fn infer_return_expr_fact(
        expr: ast::Expr,
        param_types: &std::collections::HashMap<String, String>,
        scope: &AggregateScopeFact,
        single_binding: Option<&QualifiedName>,
    ) -> Option<crate::_internal::analysis::facts::RoutineReturnExprFact> {
        use crate::_internal::analysis::facts::RoutineReturnExprFact;
        let mut current = expr;
        while let ast::Expr::ParenExpr(pe) = current {
            current = pe.expr()?;
        }
        match current {
            ast::Expr::CastExpr(ce) => ce
                .ty()
                .map(|t| RoutineReturnExprFact::ExplicitCast(t.syntax().text().to_string())),
            ast::Expr::Literal(lit) => {
                let raw = lit.syntax().text().to_string();
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("null") {
                    None
                } else if trimmed.eq_ignore_ascii_case("true")
                    || trimmed.eq_ignore_ascii_case("false")
                {
                    Some(RoutineReturnExprFact::LiteralType("boolean".to_string()))
                } else if trimmed.starts_with('$')
                    && trimmed[1..].chars().all(|c| c.is_ascii_digit())
                {
                    param_types
                        .get(trimmed)
                        .map(|pty| RoutineReturnExprFact::ParameterType(pty.clone()))
                } else if trimmed.starts_with('\'')
                    || trimmed.starts_with("E\'")
                    || trimmed.starts_with("e\'")
                    || (trimmed.starts_with('$') && trimmed.ends_with('$') && trimmed.len() >= 2)
                {
                    Some(RoutineReturnExprFact::LiteralType("text".to_string()))
                } else if trimmed.chars().all(|c| c.is_ascii_digit() || c == '_') {
                    Some(RoutineReturnExprFact::LiteralType("integer".to_string()))
                } else if trimmed
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-' | '_'))
                {
                    Some(RoutineReturnExprFact::LiteralType("numeric".to_string()))
                } else {
                    None
                }
            }
            ast::Expr::NameRef(nr) => {
                let ident = Self::resolve_name_ref(&nr);
                if ident == "null" {
                    None
                } else if ident == "true" || ident == "false" {
                    Some(RoutineReturnExprFact::LiteralType("boolean".to_string()))
                } else if !ident.starts_with('$')
                    && let Some(rel) = single_binding
                {
                    let mapped = scope
                        .bindings
                        .first()
                        .map_or_else(|| ident.clone(), |b| b.map_column(&ident));
                    Some(RoutineReturnExprFact::Column {
                        relation: Some(rel.clone()),
                        column: mapped,
                    })
                } else {
                    param_types
                        .get(&ident)
                        .map(|pty| RoutineReturnExprFact::ParameterType(pty.clone()))
                }
            }
            ast::Expr::FieldExpr(fe) => {
                if fe.star_token().is_some() {
                    return None;
                }
                let field_name = fe
                    .field()
                    .and_then(|f| f.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))?;
                let ast::Expr::NameRef(base_name) = fe.base()? else {
                    return None;
                };
                let qualifier = base_name
                    .syntax()
                    .first_token()
                    .map(|t| Self::resolve_identifier_token(t.text()))?;
                let binding = scope.bindings.iter().find(|b| b.alias == qualifier)?;
                let relation = binding.relation.clone()?;
                Some(RoutineReturnExprFact::Column {
                    relation: Some(relation),
                    column: binding.map_column(&field_name),
                })
            }
            ast::Expr::CallExpr(ce) => {
                let callee = ce.expr()?;
                let qname = match callee {
                    ast::Expr::NameRef(nr) => {
                        QualifiedName::new(None, Ident::new(Self::resolve_name_ref(&nr), true))
                    }
                    ast::Expr::FieldExpr(fe) => {
                        let fn_name = fe
                            .field()
                            .and_then(|f| f.syntax().first_token())
                            .map(|t| Self::resolve_identifier_token(t.text()))?;
                        let ast::Expr::NameRef(base) = fe.base()? else {
                            return None;
                        };
                        let schema = Self::resolve_name_ref(&base);
                        QualifiedName::new(
                            Some(Ident::new(schema, true)),
                            Ident::new(fn_name, true),
                        )
                    }
                    _ => return None,
                };
                Some(RoutineReturnExprFact::RoutineCall(qname))
            }
            _ => None,
        }
    }

    pub(super) fn extract_routine_body_dependencies(
        body: Option<squawk_syntax::ast::RoutineBody>,
        params: &[crate::_internal::analysis::facts::ParamFact],
    ) -> crate::_internal::analysis::facts::RoutineBodyDependenciesFact {
        let Some(body) = body else {
            return crate::_internal::analysis::facts::RoutineBodyDependenciesFact::default();
        };
        Self::extract_routine_body_dependencies_from_syntax(body.syntax(), params, false)
    }

    pub(super) fn extract_routine_body_dependencies_from_syntax(
        syntax: &squawk_syntax::SyntaxNode,
        params: &[crate::_internal::analysis::facts::ParamFact],
        has_syntax_error: bool,
    ) -> crate::_internal::analysis::facts::RoutineBodyDependenciesFact {
        let mut param_names = std::collections::HashSet::new();
        let mut param_types = std::collections::HashMap::new();
        let mut input_idx = 0usize;
        for p in params {
            if !matches!(
                p.mode,
                crate::_internal::analysis::facts::ParamModeFact::Out
            ) {
                input_idx += 1;
                let pos_key = format!("${input_idx}");
                param_names.insert(pos_key.clone());
                param_types.insert(pos_key, p.ty.clone());
            }
            if let Some(ref name) = p.name {
                param_names.insert(name.clone());
                param_types.insert(name.clone(), p.ty.clone());
            }
        }
        let mut relations: Vec<crate::_internal::analysis::facts::RoutineRelationReferenceFact> =
            Vec::new();
        for qname in Self::extract_view_dependencies(syntax) {
            let rel_fact = crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                relation: qname,
                column: None,
            };
            if !relations.contains(&rel_fact) {
                relations.push(rel_fact);
            }
        }
        let mut unqualified_columns = Vec::new();
        let mut return_expr = None;

        for ret_stmt in syntax.descendants().filter_map(ast::ReturnStmt::cast) {
            if let Some(expr) = ret_stmt.expr() {
                let empty_scope = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                return_expr =
                    Self::infer_return_expr_fact(expr.clone(), &param_types, &empty_scope, None);
                let mut field_children = std::collections::HashSet::new();
                let mut callees = std::collections::HashSet::new();
                for node in expr.syntax().descendants() {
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
                for name_ref in expr.syntax().descendants().filter_map(ast::NameRef::cast) {
                    if field_children.contains(name_ref.syntax())
                        || callees.contains(name_ref.syntax())
                        || Self::name_ref_in_non_column_position(&name_ref, expr.syntax())
                    {
                        continue;
                    }
                    let col_name = Self::resolve_name_ref(&name_ref);
                    let cte_names = Self::visible_cte_names_at(name_ref.syntax());
                    if param_names.contains(&col_name)
                        || cte_names.contains(&col_name)
                        || (!Self::name_ref_is_quoted(&name_ref)
                            && Self::is_sql_special_value_ident(&col_name))
                    {
                        continue;
                    }
                    if !unqualified_columns.contains(&col_name) {
                        unqualified_columns.push(col_name);
                    }
                }
            }
        }

        let has_intermediate_select =
            |node: &squawk_syntax::SyntaxNode, limit: &squawk_syntax::SyntaxNode| -> bool {
                node.ancestors()
                    .skip(1)
                    .take_while(|a| a != limit)
                    .any(|a| ast::Select::can_cast(a.kind()))
            };
        let is_top_level_select = |select: &ast::Select| -> bool {
            !select
                .syntax()
                .ancestors()
                .skip(1)
                .take_while(|a| a != syntax)
                .any(|a| {
                    ast::Select::can_cast(a.kind())
                        || ast::ReturnStmt::can_cast(a.kind())
                        || ast::WithTable::can_cast(a.kind())
                        || ast::Insert::can_cast(a.kind())
                        || ast::Update::can_cast(a.kind())
                        || ast::Delete::can_cast(a.kind())
                })
        };
        let any_enclosing_select_has_from = |select: &ast::Select| -> bool {
            select
                .syntax()
                .ancestors()
                .skip(1)
                .take_while(|a| a != syntax)
                .filter_map(ast::Select::cast)
                .any(|parent_sel| parent_sel.from_clause().is_some())
        };
        for select in syntax.descendants().filter_map(ast::Select::cast) {
            let cte_names = Self::visible_cte_names_at(select.syntax());
            let mut scope = AggregateScopeFact {
                bindings: Vec::new(),
                unknown: false,
            };
            if let Some(from) = select.from_clause() {
                for item in from.items() {
                    Self::collect_scope_item(&item, &mut scope);
                }
            }
            let single_binding = if !scope.unknown && scope.bindings.len() == 1 {
                scope.bindings[0].relation.clone()
            } else {
                None
            };
            let mut target_aliases = std::collections::HashSet::new();
            let mut has_unqualified_star = false;
            if let Some(sc) = select.select_clause()
                && let Some(tl) = sc.target_list()
            {
                let targets: Vec<_> = tl.targets().collect();
                for t in &targets {
                    if t.star_token().is_some() {
                        has_unqualified_star = true;
                    }
                    if let Some(as_name) = t.as_name()
                        && let Some(tok) = as_name.name().and_then(|n| n.syntax().first_token())
                    {
                        target_aliases.insert(Self::resolve_identifier_token(tok.text()));
                    }
                }
                if is_top_level_select(&select) {
                    if targets.len() > 1 {
                        return_expr = Some(
                            crate::_internal::analysis::facts::RoutineReturnExprFact::MultiColumn,
                        );
                    } else if targets.len() == 1
                        && let Some(expr) = targets[0].expr()
                    {
                        return_expr = Self::infer_return_expr_fact(
                            expr,
                            &param_types,
                            &scope,
                            single_binding.as_ref(),
                        );
                    } else if targets.len() == 1 && targets[0].star_token().is_some() {
                        return_expr = None;
                    }
                }
            }
            if has_unqualified_star {
                for binding in &scope.bindings {
                    if let Some(ref rel_qname) = binding.relation {
                        if rel_qname.schema.is_none()
                            && cte_names.contains(&rel_qname.name.resolve())
                        {
                            continue;
                        }
                        let star_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some("\0*".to_string()),
                            };
                        if !relations.contains(&star_fact) {
                            relations.push(star_fact);
                        }
                    }
                }
            }
            let binding_aliases: std::collections::HashSet<String> =
                scope.bindings.iter().map(|b| b.alias.clone()).collect();
            let mut field_children = std::collections::HashSet::new();
            let mut callees = std::collections::HashSet::new();
            for node in select.syntax().descendants() {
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
            for field in select
                .syntax()
                .descendants()
                .filter_map(ast::FieldExpr::cast)
            {
                if has_intermediate_select(field.syntax(), select.syntax())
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
                if let Some((binding, binding_ctes)) =
                    Self::resolve_field_binding_in_scopes(field.syntax(), syntax, &qualifier)
                    && let Some(ref rel_qname) = binding.relation
                {
                    if rel_qname.schema.is_none()
                        && binding_ctes.contains(&rel_qname.name.resolve())
                    {
                        continue;
                    }
                    let col_opt = if field.star_token().is_some() {
                        Some("\0*".to_string())
                    } else {
                        field
                            .field()
                            .and_then(|f| f.syntax().first_token())
                            .map(|t| binding.map_column(&Self::resolve_identifier_token(t.text())))
                    };
                    if let Some(col_name) = col_opt {
                        let rel_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some(col_name),
                            };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                }
            }
            let enclosing_bindings =
                Self::collect_enclosing_select_bindings(select.syntax(), syntax);
            if let Some(rel_qname) = single_binding {
                if !(rel_qname.schema.is_none() && cte_names.contains(&rel_qname.name.resolve())) {
                    let single_binding_fact = &scope.bindings[0];
                    for name_ref in select.syntax().descendants().filter_map(ast::NameRef::cast) {
                        if has_intermediate_select(name_ref.syntax(), select.syntax())
                            || field_children.contains(name_ref.syntax())
                            || callees.contains(name_ref.syntax())
                            || Self::name_ref_in_non_column_position(&name_ref, select.syntax())
                        {
                            continue;
                        }
                        let col_name = Self::resolve_name_ref(&name_ref);
                        let in_select_or_where =
                            Self::name_ref_in_select_or_where(&name_ref, select.syntax());
                        let in_group_by = Self::name_ref_in_group_by(&name_ref, select.syntax());
                        let is_standalone_sort_key =
                            Self::name_ref_is_standalone_sort_key(&name_ref, select.syntax());
                        if col_name.starts_with('$')
                            || (!in_select_or_where
                                && !in_group_by
                                && is_standalone_sort_key
                                && target_aliases.contains(&col_name))
                            || (!Self::name_ref_is_quoted(&name_ref)
                                && Self::is_sql_special_value_ident(&col_name))
                        {
                            continue;
                        }
                        let mapped_col = single_binding_fact.map_column(&col_name);
                        let is_shadowable = cte_names.contains(&col_name)
                            || binding_aliases.contains(&col_name)
                            || (!in_select_or_where
                                && in_group_by
                                && target_aliases.contains(&col_name))
                            || !enclosing_bindings.is_empty();
                        let col_ref = if is_shadowable {
                            format!("\0?~{mapped_col}")
                        } else {
                            mapped_col
                        };
                        let rel_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some(col_ref),
                            };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                        for (enc_binding, enc_ctes) in &enclosing_bindings {
                            let Some(ref enc_qname) = enc_binding.relation else {
                                continue;
                            };
                            if enc_qname.schema.is_none()
                                && enc_ctes.contains(&enc_qname.name.resolve())
                            {
                                continue;
                            }
                            let enc_mapped = enc_binding.map_column(&col_name);
                            let enc_fact =
                                crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                    relation: enc_qname.clone(),
                                    column: Some(format!("\0?*{enc_mapped}")),
                                };
                            if !relations.contains(&enc_fact) {
                                relations.push(enc_fact);
                            }
                        }
                    }
                }
            } else if !scope.unknown
                && scope.bindings.is_empty()
                && !any_enclosing_select_has_from(&select)
            {
                for name_ref in select.syntax().descendants().filter_map(ast::NameRef::cast) {
                    if has_intermediate_select(name_ref.syntax(), select.syntax())
                        || field_children.contains(name_ref.syntax())
                        || callees.contains(name_ref.syntax())
                        || Self::name_ref_in_non_column_position(&name_ref, select.syntax())
                    {
                        continue;
                    }
                    let col_name = Self::resolve_name_ref(&name_ref);
                    let in_select_or_where =
                        Self::name_ref_in_select_or_where(&name_ref, select.syntax());
                    let is_standalone_sort_key =
                        Self::name_ref_is_standalone_sort_key(&name_ref, select.syntax());
                    if param_names.contains(&col_name)
                        || cte_names.contains(&col_name)
                        || (!in_select_or_where
                            && is_standalone_sort_key
                            && target_aliases.contains(&col_name))
                        || (!Self::name_ref_is_quoted(&name_ref)
                            && Self::is_sql_special_value_ident(&col_name))
                    {
                        continue;
                    }
                    if !unqualified_columns.contains(&col_name) {
                        unqualified_columns.push(col_name);
                    }
                }
            } else {
                for name_ref in select.syntax().descendants().filter_map(ast::NameRef::cast) {
                    if has_intermediate_select(name_ref.syntax(), select.syntax())
                        || field_children.contains(name_ref.syntax())
                        || callees.contains(name_ref.syntax())
                        || Self::name_ref_in_non_column_position(&name_ref, select.syntax())
                    {
                        continue;
                    }
                    let col_name = Self::resolve_name_ref(&name_ref);
                    let in_select_or_where =
                        Self::name_ref_in_select_or_where(&name_ref, select.syntax());
                    let in_group_by = Self::name_ref_in_group_by(&name_ref, select.syntax());
                    let is_standalone_sort_key =
                        Self::name_ref_is_standalone_sort_key(&name_ref, select.syntax());
                    if col_name.starts_with('$')
                        || (!in_select_or_where
                            && !in_group_by
                            && is_standalone_sort_key
                            && target_aliases.contains(&col_name))
                        || (!Self::name_ref_is_quoted(&name_ref)
                            && Self::is_sql_special_value_ident(&col_name))
                    {
                        continue;
                    }
                    for binding in &scope.bindings {
                        let Some(ref rel_qname) = binding.relation else {
                            continue;
                        };
                        if rel_qname.schema.is_none()
                            && cte_names.contains(&rel_qname.name.resolve())
                        {
                            continue;
                        }
                        let mapped_col = binding.map_column(&col_name);
                        let rel_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some(format!("\0?*{mapped_col}")),
                            };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                    for (enc_binding, enc_ctes) in &enclosing_bindings {
                        let Some(ref enc_qname) = enc_binding.relation else {
                            continue;
                        };
                        if enc_qname.schema.is_none()
                            && enc_ctes.contains(&enc_qname.name.resolve())
                        {
                            continue;
                        }
                        let enc_mapped = enc_binding.map_column(&col_name);
                        let enc_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: enc_qname.clone(),
                                column: Some(format!("\0?*{enc_mapped}")),
                            };
                        if !relations.contains(&enc_fact) {
                            relations.push(enc_fact);
                        }
                    }
                }
            }
        }
        let has_intermediate_dml_or_select =
            |node: &squawk_syntax::SyntaxNode, limit: &squawk_syntax::SyntaxNode| -> bool {
                node.ancestors()
                    .skip(1)
                    .take_while(|a| a != limit)
                    .any(|a| {
                        ast::Select::can_cast(a.kind())
                            || ast::Update::can_cast(a.kind())
                            || ast::Delete::can_cast(a.kind())
                            || ast::Insert::can_cast(a.kind())
                            || ast::Merge::can_cast(a.kind())
                    })
            };
        let collect_dml_expr_columns =
            |dml_syntax: &squawk_syntax::SyntaxNode,
             rel_qname: &QualifiedName,
             scope: &crate::_internal::analysis::facts::AggregateScopeFact,
             cte_names: &std::collections::HashSet<String>,
             relations: &mut Vec<
                crate::_internal::analysis::facts::RoutineRelationReferenceFact,
            >| {
                let binding_aliases: std::collections::HashSet<String> =
                    scope.bindings.iter().map(|b| b.alias.clone()).collect();
                let mut field_children = std::collections::HashSet::new();
                let mut callees = std::collections::HashSet::new();
                for node in dml_syntax.descendants() {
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
                    if has_intermediate_dml_or_select(field.syntax(), dml_syntax)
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
                        let rel_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: b_qname.clone(),
                                column: Some(col_name),
                            };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                }
                if !scope.unknown && !scope.bindings.is_empty() {
                    for name_ref in dml_syntax.descendants().filter_map(ast::NameRef::cast) {
                        if has_intermediate_dml_or_select(name_ref.syntax(), dml_syntax)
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
                        let is_shadowable = param_names.contains(&col_name)
                            || cte_names.contains(&col_name)
                            || binding_aliases.contains(&col_name);
                        if scope.bindings.len() == 1 {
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
                            let rel_fact =
                                crate::_internal::analysis::facts::RoutineRelationReferenceFact {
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
                                let rel_fact =
                                    crate::_internal::analysis::facts::RoutineRelationReferenceFact {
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
            };
        for update in syntax.descendants().filter_map(ast::Update::cast) {
            let Some(rel_qname) = update
                .relation_name()
                .and_then(|rn| rn.relation_name_ref())
                .and_then(|rnr| rnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            else {
                continue;
            };
            let cte_names = Self::visible_cte_names_at(update.syntax());
            let target_alias = update
                .alias()
                .and_then(|a| a.name())
                .and_then(|n| n.syntax().first_token())
                .map(|t| Self::resolve_identifier_token(t.text()))
                .unwrap_or_else(|| rel_qname.name.resolve());
            let mut scope = AggregateScopeFact {
                bindings: vec![crate::_internal::analysis::facts::AggregateBindingFact {
                    alias: target_alias,
                    relation: Some(rel_qname.clone()),
                    column_aliases: Vec::new(),
                }],
                unknown: false,
            };
            if let Some(from) = update.from_clause() {
                for item in from.items() {
                    Self::collect_scope_item(&item, &mut scope);
                }
            }
            for col_target in update
                .syntax()
                .descendants()
                .filter_map(ast::ColumnTarget::cast)
            {
                if !has_intermediate_dml_or_select(col_target.syntax(), update.syntax())
                    && let Some(tok) = col_target.name().and_then(|n| n.syntax().first_token())
                {
                    let rel_fact =
                        crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                            relation: rel_qname.clone(),
                            column: Some(Self::resolve_identifier_token(tok.text())),
                        };
                    if !relations.contains(&rel_fact) {
                        relations.push(rel_fact);
                    }
                }
            }
            collect_dml_expr_columns(
                update.syntax(),
                &rel_qname,
                &scope,
                &cte_names,
                &mut relations,
            );
        }
        for delete in syntax.descendants().filter_map(ast::Delete::cast) {
            let Some(rel_qname) = delete
                .relation_name()
                .and_then(|rn| rn.relation_name_ref())
                .and_then(|rnr| rnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            else {
                continue;
            };
            let cte_names = Self::visible_cte_names_at(delete.syntax());
            let target_alias = delete
                .alias()
                .and_then(|a| a.name())
                .and_then(|n| n.syntax().first_token())
                .map(|t| Self::resolve_identifier_token(t.text()))
                .unwrap_or_else(|| rel_qname.name.resolve());
            let mut scope = AggregateScopeFact {
                bindings: vec![crate::_internal::analysis::facts::AggregateBindingFact {
                    alias: target_alias,
                    relation: Some(rel_qname.clone()),
                    column_aliases: Vec::new(),
                }],
                unknown: false,
            };
            if let Some(using) = delete.using_clause() {
                for item in using.items() {
                    Self::collect_scope_item(&item, &mut scope);
                }
            }
            collect_dml_expr_columns(
                delete.syntax(),
                &rel_qname,
                &scope,
                &cte_names,
                &mut relations,
            );
        }
        for insert in syntax.descendants().filter_map(ast::Insert::cast) {
            let Some(rel_qname) = insert
                .relation_name_ref()
                .and_then(|rnr| rnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            else {
                continue;
            };
            let cte_names = Self::visible_cte_names_at(insert.syntax());
            if let Some(ctl) = insert.column_target_list() {
                for col_target in ctl.column_targets() {
                    if let Some(tok) = col_target.name().and_then(|n| n.syntax().first_token()) {
                        let col_name = Self::resolve_identifier_token(tok.text());
                        let rel_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some(col_name),
                            };
                        if !relations.contains(&rel_fact) {
                            relations.push(rel_fact);
                        }
                    }
                }
            } else {
                match insert.insert_source() {
                    Some(ast::InsertSource::DefaultValues(_)) => {}
                    Some(ast::InsertSource::SelectVariant(ast::SelectVariant::Values(values))) => {
                        let max_cols = values
                            .row_list()
                            .map(|rl| rl.rows().map(|r| r.exprs().count()).max().unwrap_or(0))
                            .unwrap_or(0);
                        for pos in 0..max_cols {
                            let pos_fact =
                                crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                    relation: rel_qname.clone(),
                                    column: Some(format!("\0?*\0@{pos}")),
                                };
                            if !relations.contains(&pos_fact) {
                                relations.push(pos_fact);
                            }
                        }
                    }
                    Some(ast::InsertSource::SelectVariant(ast::SelectVariant::Select(sel))) => {
                        let exact_width =
                            sel.select_clause().and_then(|sc| sc.target_list()).and_then(
                                |tl| {
                                    let targets: Vec<_> = tl.targets().collect();
                                    let has_star = targets.iter().any(|t| {
                                        t.star_token().is_some()
                                            || t.expr().is_some_and(|e| {
                                                matches!(e, ast::Expr::FieldExpr(ref fe) if fe.star_token().is_some())
                                            })
                                    });
                                    if !has_star && !targets.is_empty() {
                                        Some(targets.len())
                                    } else {
                                        None
                                    }
                                },
                            );
                        for col in exact_width
                            .map(|w| {
                                (0..w)
                                    .map(|pos| format!("\0?*\0@{pos}"))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_else(|| vec!["\0*".to_string()])
                        {
                            let fact =
                                crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                    relation: rel_qname.clone(),
                                    column: Some(col),
                                };
                            if !relations.contains(&fact) {
                                relations.push(fact);
                            }
                        }
                    }
                    _ => {
                        let star_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some("\0*".to_string()),
                            };
                        if !relations.contains(&star_fact) {
                            relations.push(star_fact);
                        }
                    }
                }
            }
            for col_target in insert
                .syntax()
                .descendants()
                .filter_map(ast::ColumnTarget::cast)
            {
                if has_intermediate_dml_or_select(col_target.syntax(), insert.syntax()) {
                    continue;
                }
                if let Some(tok) = col_target.name().and_then(|n| n.syntax().first_token()) {
                    let col_name = Self::resolve_identifier_token(tok.text());
                    let rel_fact =
                        crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                            relation: rel_qname.clone(),
                            column: Some(col_name),
                        };
                    if !relations.contains(&rel_fact) {
                        relations.push(rel_fact);
                    }
                }
            }
            let target_alias = insert
                .alias()
                .and_then(|a| a.name())
                .and_then(|n| n.syntax().first_token())
                .map(|t| Self::resolve_identifier_token(t.text()))
                .unwrap_or_else(|| rel_qname.name.resolve());
            let scope = AggregateScopeFact {
                bindings: vec![crate::_internal::analysis::facts::AggregateBindingFact {
                    alias: target_alias,
                    relation: Some(rel_qname.clone()),
                    column_aliases: Vec::new(),
                }],
                unknown: false,
            };
            collect_dml_expr_columns(
                insert.syntax(),
                &rel_qname,
                &scope,
                &cte_names,
                &mut relations,
            );
        }
        for merge in syntax.descendants().filter_map(ast::Merge::cast) {
            let Some(rel_qname) = merge
                .table_relation_name()
                .and_then(|trn| trn.table_name_ref())
                .and_then(|tnr| tnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            else {
                continue;
            };
            let cte_names = Self::visible_cte_names_at(merge.syntax());
            let target_alias = merge
                .alias()
                .and_then(|a| a.name())
                .and_then(|n| n.syntax().first_token())
                .map(|t| Self::resolve_identifier_token(t.text()))
                .unwrap_or_else(|| rel_qname.name.resolve());
            let target_binding = crate::_internal::analysis::facts::AggregateBindingFact {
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
            for col_target in merge
                .syntax()
                .descendants()
                .filter_map(ast::ColumnTarget::cast)
            {
                if !has_intermediate_dml_or_select(col_target.syntax(), merge.syntax())
                    && let Some(tok) = col_target.name().and_then(|n| n.syntax().first_token())
                {
                    let rel_fact =
                        crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                            relation: rel_qname.clone(),
                            column: Some(Self::resolve_identifier_token(tok.text())),
                        };
                    if !relations.contains(&rel_fact) {
                        relations.push(rel_fact);
                    }
                }
            }
            for merge_insert in merge
                .syntax()
                .descendants()
                .filter_map(ast::MergeInsert::cast)
            {
                if has_intermediate_dml_or_select(merge_insert.syntax(), merge.syntax()) {
                    continue;
                }
                if merge_insert.column_target_list().is_none()
                    && let Some(values) = merge_insert.values()
                {
                    let max_cols = values
                        .row_list()
                        .map(|rl| rl.rows().map(|r| r.exprs().count()).max().unwrap_or(0))
                        .unwrap_or(0);
                    for pos in 0..max_cols {
                        let pos_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: rel_qname.clone(),
                                column: Some(format!("\0?*\0@{pos}")),
                            };
                        if !relations.contains(&pos_fact) {
                            relations.push(pos_fact);
                        }
                    }
                }
            }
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
                collect_dml_expr_columns(
                    &clause_syn,
                    &rel_qname,
                    clause_scope,
                    &cte_names,
                    &mut relations,
                );
            }
        }
        if let Some(last_stmt) = syntax
            .children()
            .filter(|n| ast::Stmt::can_cast(n.kind()) || ast::ReturnStmt::can_cast(n.kind()))
            .last()
            && !(ast::Select::can_cast(last_stmt.kind())
                || ast::ParenSelect::can_cast(last_stmt.kind())
                || ast::CompoundSelect::can_cast(last_stmt.kind())
                || ast::ReturnStmt::can_cast(last_stmt.kind()))
        {
            return_expr = None;
        }
        crate::_internal::analysis::facts::RoutineBodyDependenciesFact {
            relations,
            routines: Self::extract_view_routines(syntax),
            types: Self::extract_view_cast_types(syntax),
            unqualified_columns,
            return_expr,
            has_syntax_error,
        }
    }

    fn extract_sql_string_validation_dependencies(
        options: &[crate::_internal::analysis::facts::FuncOptionFact],
        params: &[crate::_internal::analysis::facts::ParamFact],
    ) -> crate::_internal::analysis::facts::RoutineBodyDependenciesFact {
        let language = options
            .iter()
            .find_map(|opt| match opt {
                crate::_internal::analysis::facts::FuncOptionFact::Language(l) => Some(l.as_str()),
                _ => None,
            })
            .unwrap_or("sql");
        if !language.eq_ignore_ascii_case("sql") {
            return crate::_internal::analysis::facts::RoutineBodyDependenciesFact::default();
        }
        let Some(sql_def) = options.iter().find_map(|opt| match opt {
            crate::_internal::analysis::facts::FuncOptionFact::As {
                definition: Some(def),
                obj_file: None,
                ..
            } => Some(def.as_str()),
            _ => None,
        }) else {
            return crate::_internal::analysis::facts::RoutineBodyDependenciesFact::default();
        };
        let trimmed = sql_def.trim();
        if trimmed.is_empty() {
            return crate::_internal::analysis::facts::RoutineBodyDependenciesFact::default();
        }
        let normalized =
            crate::_internal::engine::engine::SafeMigrateEngine::normalize_execute(trimmed);
        let parsed = squawk_syntax::SourceFile::parse(&normalized);
        let has_syntax_error = !parsed.errors().is_empty();
        Self::extract_routine_body_dependencies_from_syntax(
            parsed.tree().syntax(),
            params,
            has_syntax_error,
        )
    }

    pub(super) fn extract_create_function(
        node: &squawk_syntax::ast::CreateFunction,
    ) -> Option<StatementFact> {
        let path = node.name()?.path()?;
        let name = Self::path_to_qualified_name(&path)?;
        let or_replace = node.or_replace().is_some();
        let params: Vec<_> = node
            .param_list()
            .map(|pl| pl.params().map(|p| Self::extract_param(&p)).collect())
            .unwrap_or_default();
        let return_type = node.ret_type().map(|r| Self::extract_ret_type(&r));
        let options: Vec<_> = node
            .option_list()
            .map(|ol| {
                ol.options()
                    .map(|o| Self::extract_func_option(&o))
                    .collect()
            })
            .unwrap_or_default();

        let body_dependencies = Self::extract_routine_body_dependencies(node.body(), &params);
        let validation_dependencies = if node.body().is_some() {
            body_dependencies.clone()
        } else {
            Self::extract_sql_string_validation_dependencies(&options, &params)
        };
        Some(StatementFact::CreateFunction(
            crate::_internal::analysis::facts::CreateFunctionFact {
                name,
                or_replace,
                params,
                return_type,
                options,
                body_dependencies,
                validation_dependencies,
            },
        ))
    }

    pub(super) fn extract_alter_function(node: &ast::AlterFunction) -> Option<StatementFact> {
        let path = node.function_sig()?.function_name_ref()?.path_ref()?;
        let name = Self::path_ref_to_qualified_name(&path)?;
        let params =
            Self::extract_signature_params(node.function_sig().and_then(|sig| sig.param_list()));

        let action = node.action().and_then(|a| match a {
            ast::AlterFunctionAction::FunctionRenameTo(rt) => {
                let new_name = Self::resolve_name(rt.function_name()?.path()?.segment()?);
                Some(
                    crate::_internal::analysis::facts::AlterFunctionAction::Rename {
                        from: name.name.resolve(),
                        to: new_name,
                    },
                )
            }
            ast::AlterFunctionAction::OwnerTo(ot) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::OwnerChange(
                    Self::extract_role(&ot.role_ref()?),
                ),
            ),
            ast::AlterFunctionAction::SetSchema(ss) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::SchemaChange {
                    new_schema: Self::resolve_ast_identifier(&ss.schema_ref()?),
                },
            ),
            ast::AlterFunctionAction::DependsOnExtension(de) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::DependsOnExtension {
                    extension: Self::resolve_ast_identifier(&de.extension_ref()?),
                },
            ),
            ast::AlterFunctionAction::NoDependsOnExtension(nde) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::NoDependsOnExtension {
                    extension: Self::resolve_ast_identifier(&nde.extension_ref()?),
                },
            ),
            ast::AlterFunctionAction::FuncOptionList(ol) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    ol.options()
                        .map(|o| Self::extract_func_option(&o))
                        .collect(),
                ),
            ),
        });

        Some(StatementFact::AlterFunction(
            crate::_internal::analysis::facts::AlterFunctionFact {
                name,
                params,
                action: action?,
            },
        ))
    }

    pub(super) fn extract_drop_function(
        node: &squawk_syntax::ast::DropFunction,
    ) -> Option<StatementFact> {
        let sigs = node
            .function_sig_list()
            .map(|sl| {
                sl.function_sigs()
                    .filter_map(|sig| {
                        let path = sig.function_name_ref()?.path_ref()?;
                        Some(crate::_internal::analysis::facts::FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path).unwrap_or_else(|| {
                                QualifiedName::new(None, Ident::new("unknown".to_string(), false))
                            }),
                            params: Self::extract_signature_params(sig.param_list()),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Some(StatementFact::DropFunction(
            crate::_internal::analysis::facts::DropFunctionFact {
                signatures: sigs,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_create_procedure(
        node: &squawk_syntax::ast::CreateProcedure,
    ) -> Option<StatementFact> {
        let path = node.name()?.path()?;
        let name = Self::path_to_qualified_name(&path)?;
        let or_replace = node.or_replace().is_some();
        let params: Vec<_> = node
            .param_list()
            .map(|pl| pl.params().map(|p| Self::extract_param(&p)).collect())
            .unwrap_or_default();
        let options: Vec<_> = node
            .option_list()
            .map(|ol| {
                ol.options()
                    .map(|o| Self::extract_func_option(&o))
                    .collect()
            })
            .unwrap_or_default();

        let body_dependencies = Self::extract_routine_body_dependencies(node.body(), &params);
        let validation_dependencies = if node.body().is_some() {
            body_dependencies.clone()
        } else {
            Self::extract_sql_string_validation_dependencies(&options, &params)
        };
        Some(StatementFact::CreateProcedure(
            crate::_internal::analysis::facts::CreateProcedureFact {
                name,
                or_replace,
                params,
                options,
                body_dependencies,
                validation_dependencies,
            },
        ))
    }

    pub(super) fn extract_alter_procedure(node: &ast::AlterProcedure) -> Option<StatementFact> {
        let path = node.procedure_sig()?.procedure_name_ref()?.path_ref()?;
        let name = Self::path_ref_to_qualified_name(&path)?;
        let params =
            Self::extract_signature_params(node.procedure_sig().and_then(|sig| sig.param_list()));

        let action = node.action().and_then(|a| match a {
            ast::AlterProcedureAction::ProcedureRenameTo(rt) => {
                let new_name = Self::resolve_name(rt.procedure_name()?.path()?.segment()?);
                Some(
                    crate::_internal::analysis::facts::AlterFunctionAction::Rename {
                        from: name.name.resolve(),
                        to: new_name,
                    },
                )
            }
            ast::AlterProcedureAction::OwnerTo(ot) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::OwnerChange(
                    Self::extract_role(&ot.role_ref()?),
                ),
            ),
            ast::AlterProcedureAction::SetSchema(ss) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::SchemaChange {
                    new_schema: Self::resolve_ast_identifier(&ss.schema_ref()?),
                },
            ),
            ast::AlterProcedureAction::DependsOnExtension(de) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::DependsOnExtension {
                    extension: Self::resolve_ast_identifier(&de.extension_ref()?),
                },
            ),
            ast::AlterProcedureAction::NoDependsOnExtension(nde) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::NoDependsOnExtension {
                    extension: Self::resolve_ast_identifier(&nde.extension_ref()?),
                },
            ),
            // A procedure takes the same option list a function does, so
            // dropping it here turned `ALTER PROCEDURE ... SECURITY DEFINER`
            // into an unmodeled statement even though PostgreSQL applies it.
            ast::AlterProcedureAction::FuncOptionList(ol) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    ol.options()
                        .map(|option| Self::extract_func_option(&option))
                        .collect(),
                ),
            ),
        });

        Some(StatementFact::AlterProcedure(
            crate::_internal::analysis::facts::AlterProcedureFact {
                name,
                params,
                action: action?,
            },
        ))
    }

    pub(super) fn extract_drop_procedure(
        node: &squawk_syntax::ast::DropProcedure,
    ) -> Option<StatementFact> {
        let sigs = node
            .procedure_sig_list()
            .map(|sl| {
                sl.procedure_sigs()
                    .filter_map(|sig| {
                        let path = sig.procedure_name_ref()?.path_ref()?;
                        Some(crate::_internal::analysis::facts::FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path).unwrap_or_else(|| {
                                QualifiedName::new(None, Ident::new("unknown".to_string(), false))
                            }),
                            params: Self::extract_signature_params(sig.param_list()),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Some(StatementFact::DropProcedure(
            crate::_internal::analysis::facts::DropProcedureFact {
                signatures: sigs,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_signature_params(params: Option<ast::ParamList>) -> Vec<String> {
        let Some(params) = params else {
            return vec!["\0omitted".to_string()];
        };
        Some(params)
            .map(|params| {
                let direct = params.params().collect::<Vec<_>>();
                let ordered = params
                    .aggregate_order_by()
                    .into_iter()
                    .flat_map(|order_by| order_by.params())
                    .collect::<Vec<_>>();
                let ordered = if Self::folds_ordered_variadic(&direct, &ordered) {
                    Vec::new()
                } else {
                    ordered
                };
                direct
                    .into_iter()
                    .chain(ordered)
                    .filter_map(|param| {
                        if matches!(param.mode(), Some(ast::ParamMode::ParamOut(_))) {
                            return None;
                        }
                        Some(
                            param
                                .func_type()
                                .map(|ty| ty.syntax().text().to_string())
                                .unwrap_or_else(|| "unknown".to_string()),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn folds_ordered_variadic(
        direct: &[squawk_syntax::ast::Param],
        ordered: &[squawk_syntax::ast::Param],
    ) -> bool {
        let Some(last_direct) = direct.last() else {
            return false;
        };
        if !matches!(last_direct.mode(), Some(ast::ParamMode::ParamVariadic(_)))
            || ordered.len() != 1
            || !matches!(ordered[0].mode(), Some(ast::ParamMode::ParamVariadic(_)))
        {
            return false;
        }
        last_direct
            .func_type()
            .map(|ty| ty.syntax().text().to_string())
            == ordered[0]
                .func_type()
                .map(|ty| ty.syntax().text().to_string())
    }

    /// Extract an aggregate's signature, kind, and direct-argument count.
    pub(super) fn extract_create_aggregate(node: &ast::CreateAggregate) -> Option<StatementFact> {
        let name = Self::path_to_qualified_name(&node.aggregate_name()?.path()?)?;
        let attributes = Self::extract_attribute_list(node.attribute_list());
        let hypothetical = attributes.iter().any(|attribute| {
            attribute.name.eq_ignore_ascii_case("hypothetical")
                && !matches!(
                    attribute
                        .value
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "false" | "f" | "0"
                )
        });
        let (params, kind, direct_count) = if let Some(params) = node.param_list() {
            let direct_params = params.params().collect::<Vec<_>>();
            let ordered_params = params
                .aggregate_order_by()
                .into_iter()
                .flat_map(|order_by| order_by.params())
                .collect::<Vec<_>>();
            let fold_ordered = Self::folds_ordered_variadic(&direct_params, &ordered_params);
            let direct = direct_params
                .iter()
                .map(Self::extract_param)
                .collect::<Vec<_>>();
            let ordered = ordered_params
                .iter()
                .map(Self::extract_param)
                .collect::<Vec<_>>();
            let kind = if ordered.is_empty() {
                crate::_internal::model::aggregate::AggregateKind::Normal
            } else if hypothetical {
                crate::_internal::model::aggregate::AggregateKind::Hypothetical
            } else {
                crate::_internal::model::aggregate::AggregateKind::OrderedSet
            };
            let direct_count = direct.len();
            let params = if fold_ordered {
                direct
            } else {
                direct.into_iter().chain(ordered).collect()
            };
            (params, kind, direct_count)
        } else {
            let params = attributes
                .iter()
                .find(|attribute| attribute.name.eq_ignore_ascii_case("basetype"))
                .filter(|attribute| {
                    !matches!(
                        attribute
                            .value
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .as_str(),
                        "any" | "*"
                    )
                })
                .map(|attribute| {
                    vec![crate::_internal::analysis::facts::ParamFact {
                        mode: crate::_internal::analysis::facts::ParamModeFact::In,
                        name: None,
                        ty: attribute.value.clone().unwrap_or_default(),
                        default: None,
                    }]
                })
                .unwrap_or_default();
            let direct_count = params.len();
            (
                params,
                crate::_internal::model::aggregate::AggregateKind::Normal,
                direct_count,
            )
        };
        Some(StatementFact::CreateAggregate(
            crate::_internal::analysis::facts::CreateAggregateFact {
                name,
                or_replace: node.or_replace().is_some(),
                params,
                kind,
                direct_count,
                // The parser keeps the transition functions, state type, and
                // initial condition as attribute options. Recording them keeps
                // the definition honest about what it knows, so the state's
                // limits follow from the fact rather than from a blanket
                // statement that the whole definition was discarded.
                definition: attributes
                    .into_iter()
                    .map(
                        |attribute| crate::_internal::analysis::facts::AggregateOptionFact {
                            name: attribute.name,
                            value: attribute.value.unwrap_or_default(),
                        },
                    )
                    .collect(),
            },
        ))
    }

    pub(super) fn extract_alter_aggregate(node: &ast::AlterAggregate) -> Option<StatementFact> {
        let aggregate = node.aggregate()?;
        let name = Self::path_ref_to_qualified_name(&aggregate.path_ref()?)?;
        let params = Self::extract_signature_params(aggregate.param_list());
        let action = match node.action()? {
            ast::AlterAggregateAction::AggregateRenameTo(rename) => {
                let to = Self::path_to_qualified_name(&rename.aggregate_name()?.path()?)?
                    .name
                    .resolve();
                crate::_internal::analysis::facts::AlterFunctionAction::Rename {
                    from: name.name.resolve(),
                    to,
                }
            }
            ast::AlterAggregateAction::OwnerTo(owner) => {
                crate::_internal::analysis::facts::AlterFunctionAction::OwnerChange(
                    Self::extract_role(&owner.role_ref()?),
                )
            }
            ast::AlterAggregateAction::SetSchema(set_schema) => {
                crate::_internal::analysis::facts::AlterFunctionAction::SchemaChange {
                    new_schema: Self::resolve_ast_identifier(&set_schema.schema_ref()?),
                }
            }
        };
        Some(StatementFact::AlterAggregate(
            crate::_internal::analysis::facts::AlterAggregateFact {
                name,
                params,
                action,
            },
        ))
    }

    pub(super) fn extract_drop_aggregate(node: &ast::DropAggregate) -> Option<StatementFact> {
        let signatures = node
            .aggregates()
            .filter_map(|aggregate| {
                Some(crate::_internal::analysis::facts::FunctionSigFact {
                    name: Self::path_ref_to_qualified_name(&aggregate.path_ref()?)?,
                    params: Self::extract_signature_params(aggregate.param_list()),
                })
            })
            .collect();
        Some(StatementFact::DropAggregate(
            crate::_internal::analysis::facts::DropAggregateFact {
                signatures,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_alter_routine(node: &ast::AlterRoutine) -> Option<StatementFact> {
        let sig = node.routine_sig()?;
        let path = sig.routine_name_ref()?.path_ref()?;
        let name = Self::path_ref_to_qualified_name(&path)?;
        let params = Self::extract_signature_params(sig.param_list());

        let action = node.action().and_then(|a| match a {
            ast::AlterRoutineAction::RoutineRenameTo(rt) => {
                let new_name = Self::resolve_name(rt.routine_name()?.path()?.segment()?);
                Some(
                    crate::_internal::analysis::facts::AlterFunctionAction::Rename {
                        from: name.name.resolve(),
                        to: new_name,
                    },
                )
            }
            ast::AlterRoutineAction::OwnerTo(ot) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::OwnerChange(
                    Self::extract_role(&ot.role_ref()?),
                ),
            ),
            ast::AlterRoutineAction::SetSchema(ss) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::SchemaChange {
                    new_schema: Self::resolve_ast_identifier(&ss.schema_ref()?),
                },
            ),
            ast::AlterRoutineAction::DependsOnExtension(de) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::DependsOnExtension {
                    extension: Self::resolve_ast_identifier(&de.extension_ref()?),
                },
            ),
            ast::AlterRoutineAction::NoDependsOnExtension(nde) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::NoDependsOnExtension {
                    extension: Self::resolve_ast_identifier(&nde.extension_ref()?),
                },
            ),
            ast::AlterRoutineAction::FuncOptionList(ol) => Some(
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    ol.options()
                        .map(|o| Self::extract_func_option(&o))
                        .collect(),
                ),
            ),
        });

        Some(StatementFact::AlterRoutine(
            crate::_internal::analysis::facts::AlterRoutineFact {
                name,
                params,
                action: action?,
            },
        ))
    }

    pub(super) fn extract_drop_routine(node: &ast::DropRoutine) -> Option<StatementFact> {
        let signatures = node
            .routine_sig_list()
            .map(|sl| {
                sl.routine_sigs()
                    .filter_map(|sig| {
                        let path = sig.routine_name_ref()?.path_ref()?;
                        Some(crate::_internal::analysis::facts::FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path)?,
                            params: Self::extract_signature_params(sig.param_list()),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Some(StatementFact::DropRoutine(
            crate::_internal::analysis::facts::DropRoutineFact {
                signatures,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }
}
