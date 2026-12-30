//! AST extraction for views and materialized views (`CREATE/ALTER/DROP/REFRESH [MATERIALIZED] VIEW`),
//! plus shared query-scope, CTE, and dependency helpers used by views, DML, and SQL routine bodies.

use super::*;

impl AstVisitor {
    /// Output columns of a `SELECT`, or `None` when the projection is anything
    /// other than plain column references. A view's column types come from
    /// analysing the query, so an expression output cannot be typed offline.
    pub(super) fn extract_select_outputs(
        select: &ast::SelectClause,
        source_binding: Option<&str>,
    ) -> Option<Vec<crate::_internal::analysis::facts::SelectOutputFact>> {
        select
            .target_list()?
            .targets()
            .map(|target| {
                if target.star_token().is_some() {
                    return Some(crate::_internal::analysis::facts::SelectOutputFact::AllColumns);
                }
                let explicit_alias = target
                    .as_name()
                    .and_then(|alias| alias.name())
                    .and_then(|name| name.syntax().first_token())
                    .map(|token| Self::resolve_identifier_token(token.text()));
                let mut expr = target.expr()?;
                while let ast::Expr::ParenExpr(paren) = expr {
                    expr = paren.expr()?;
                }
                match expr {
                    ast::Expr::NameRef(name) => {
                        let source_name =
                            Self::resolve_identifier_token(name.syntax().first_token()?.text());
                        if !Self::name_ref_is_quoted(&name)
                            && (source_name.eq_ignore_ascii_case("true")
                                || source_name.eq_ignore_ascii_case("false"))
                        {
                            return Some(
                                crate::_internal::analysis::facts::SelectOutputFact::Typed {
                                    output_name: explicit_alias
                                        .unwrap_or_else(|| "bool".to_string()),
                                    declared_type: Some("boolean".to_string()),
                                },
                            );
                        }
                        if !Self::name_ref_is_quoted(&name)
                            && source_name.eq_ignore_ascii_case("null")
                        {
                            return Some(
                                crate::_internal::analysis::facts::SelectOutputFact::Typed {
                                    output_name: explicit_alias
                                        .unwrap_or_else(|| "?column?".to_string()),
                                    declared_type: Some("text".to_string()),
                                },
                            );
                        }
                        let output_name = explicit_alias.unwrap_or_else(|| source_name.clone());
                        Some(
                            crate::_internal::analysis::facts::SelectOutputFact::Column {
                                source_name,
                                output_name,
                            },
                        )
                    }
                    ast::Expr::FieldExpr(fe) => {
                        // Only treat two-segment `rel.col` / `rel.*` as relation-qualified when
                        // the qualifier matches the single FROM source binding; otherwise
                        // `col.field` may be composite field access.
                        let Some(ast::Expr::NameRef(base_ref)) = fe.base() else {
                            return None;
                        };
                        let qualifier =
                            Self::resolve_identifier_token(base_ref.syntax().first_token()?.text());
                        if source_binding != Some(qualifier.as_str()) {
                            return None;
                        }
                        if fe.star_token().is_some() {
                            return Some(
                                crate::_internal::analysis::facts::SelectOutputFact::AllColumns,
                            );
                        }
                        let source_name = Self::resolve_identifier_token(
                            fe.field()?.syntax().first_token()?.text(),
                        );
                        let output_name = explicit_alias.unwrap_or_else(|| source_name.clone());
                        Some(
                            crate::_internal::analysis::facts::SelectOutputFact::Column {
                                source_name,
                                output_name,
                            },
                        )
                    }
                    ast::Expr::CastExpr(cast) => {
                        let declared_type = cast.ty().map(|t| t.syntax().text().to_string());
                        let mut inner = cast.expr();
                        while let Some(ast::Expr::ParenExpr(p)) = inner {
                            inner = p.expr();
                        }
                        let derived_name = match inner {
                            Some(ast::Expr::NameRef(n)) => {
                                let raw = n
                                    .syntax()
                                    .first_token()
                                    .map(|t| Self::resolve_identifier_token(t.text()));
                                match raw.as_deref() {
                                    Some(s)
                                        if !Self::name_ref_is_quoted(&n)
                                            && (s.eq_ignore_ascii_case("null")
                                                || s.eq_ignore_ascii_case("true")
                                                || s.eq_ignore_ascii_case("false")) =>
                                    {
                                        None
                                    }
                                    _ => raw,
                                }
                            }
                            Some(ast::Expr::FieldExpr(fe)) => fe
                                .field()
                                .and_then(|f| f.syntax().first_token())
                                .map(|t| Self::resolve_identifier_token(t.text())),
                            _ => None,
                        }
                        .or_else(|| {
                            cast.ty()
                                .and_then(|ty| ty.path_ref())
                                .and_then(|pr| pr.unqualified_segment())
                                .map(|seg| Self::resolve_identifier_token(seg.text()))
                        })
                        .unwrap_or_else(|| "?column?".to_string());
                        Some(crate::_internal::analysis::facts::SelectOutputFact::Typed {
                            output_name: explicit_alias.unwrap_or(derived_name),
                            declared_type,
                        })
                    }
                    ast::Expr::Literal(lit) => {
                        let kind = lit.kind();
                        let declared_type = match kind {
                            Some(ast::LitKind::True(_) | ast::LitKind::False(_)) => {
                                Some("boolean".to_string())
                            }
                            Some(
                                ast::LitKind::Null(_)
                                | ast::LitKind::String(_)
                                | ast::LitKind::EscString(_)
                                | ast::LitKind::DollarQuotedString(_)
                                | ast::LitKind::UnicodeEscString(_)
                                | ast::LitKind::NationalString(_),
                            ) => Some("text".to_string()),
                            Some(ast::LitKind::IntNumber(_)) => {
                                let ty = match lit.integer_value_u64() {
                                    Some(v) if i32::try_from(v).is_ok() => "integer",
                                    Some(v) if i64::try_from(v).is_ok() => "bigint",
                                    _ => "numeric",
                                };
                                Some(ty.to_string())
                            }
                            Some(ast::LitKind::NumericNumber(_)) => Some("numeric".to_string()),
                            _ => None,
                        };
                        let default_name = if lit.bool_value().is_some() {
                            "bool".to_string()
                        } else {
                            "?column?".to_string()
                        };
                        Some(crate::_internal::analysis::facts::SelectOutputFact::Typed {
                            output_name: explicit_alias.unwrap_or(default_name),
                            declared_type,
                        })
                    }
                    _ => None,
                }
            })
            .collect::<Option<Vec<_>>>()
    }

    /// Extracts a `CREATE [OR REPLACE] VIEW` statement, computing its column projection,
    /// simple-updatability verdict, and dependencies on tables, columns, routines, and cast types.
    pub(super) fn extract_create_view(node: &CreateView) -> Option<StatementFact> {
        let path = node.view()?.path()?;
        let query = node.query();
        let is_fromless_select = matches!(
            &query,
            Some(ast::SelectVariant::Select(select)) if select.from_clause().is_none()
        );
        let (select_source, select_outputs) = Self::extract_single_source_projection(query.clone());
        let projection_was_complete = select_outputs.is_some();
        let select_outputs = select_outputs.unwrap_or_default();
        let fromless_complete = is_fromless_select
            && projection_was_complete
            && !select_outputs.is_empty()
            && select_outputs.iter().all(|o| {
                matches!(
                    o,
                    crate::_internal::analysis::facts::SelectOutputFact::Typed { .. }
                )
            });
        let mut options = node
            .with_params()
            .and_then(|params| params.attribute_list())
            .map(|attribute_list| Self::extract_attribute_list(Some(attribute_list)))
            .unwrap_or_default();
        // `WITH [LOCAL] CHECK OPTION` is a `check_option` reloption, and is
        // what makes the auto-updatable precondition apply.
        if let Some(check) = node.with_check_option() {
            let local = matches!(
                check.check_option_level(),
                Some(ast::CheckOptionLevel::LocalCheckOption(_))
            );
            options.push(crate::_internal::analysis::facts::AttributeFact {
                name: "check_option".to_string(),
                value: Some(if local { "local" } else { "cascaded" }.to_string()),
                namespace: None,
            });
        }
        let outcome = Self::view_updatability(query);
        Some(StatementFact::CreateView {
            name: Self::path_to_qualified_name(&path)?,
            or_replace: node.or_replace().is_some(),
            depends_on: Self::extract_view_dependencies(node.syntax()),
            column_list: node
                .column_list()
                .map(|list| {
                    list.column_names()
                        .filter_map(|name| {
                            Some(Self::resolve_identifier_token(name.ident_token()?.text()))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            options,
            updatability: outcome.with_aggregates,
            updatability_without_aggregates: outcome.without_aggregates,
            aggregate_candidates: outcome.aggregate_candidates,
            select_projection_complete: (select_source.is_some() && projection_was_complete)
                || fromless_complete,
            select_outputs,
            select_source,
            select_source_name: outcome.select_source_name,
            routines: Self::extract_view_routines(node.syntax()),
            cast_types: Self::extract_view_cast_types(node.syntax()),
            column_dependencies: Self::extract_view_column_dependencies(node.syntax()),
        })
    }

    /// Whether PostgreSQL would accept `WITH CHECK OPTION` on this view query,
    /// mirroring `view_query_is_auto_updatable(query, true)`. Only the
    /// unambiguous syntax is settled here; a query whose verdict depends on
    /// the search path is read twice, and an unplaceable target stays unknown.
    pub(super) fn view_updatability(query: Option<ast::SelectVariant>) -> ViewUpdatabilityOutcome {
        use crate::_internal::analysis::facts::ViewUpdatabilityFact as V;
        use crate::_internal::model::relation::ViewUpdatabilityReason as R;
        match query {
            Some(ast::SelectVariant::Select(select)) => Self::select_updatability(&select),
            Some(ast::SelectVariant::ParenSelect(paren)) => Self::view_updatability(paren.select()),
            Some(ast::SelectVariant::CompoundSelect(_)) => {
                ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::SetOperation))
            }
            Some(ast::SelectVariant::Values(_)) => {
                ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::SingleRelation))
            }
            // `TABLE t` and `SELECT ... INTO` are not a plain projection the
            // rest of the analysis expects, so do not claim a verdict.
            Some(ast::SelectVariant::Table(_)) | Some(ast::SelectVariant::SelectInto(_)) | None => {
                ViewUpdatabilityOutcome::settled(V::Unknown)
            }
        }
    }

    /// Decide whether a view select is updatable. Two readings are returned
    /// because an unqualified call may be an aggregate; the resolver narrows
    /// that later.
    pub(super) fn select_updatability(select: &ast::Select) -> ViewUpdatabilityOutcome {
        use crate::_internal::analysis::facts::ViewUpdatabilityFact as V;
        use crate::_internal::model::relation::ViewUpdatabilityReason as R;
        if select
            .select_clause()
            .and_then(|clause| clause.select_quantifier())
            .is_some_and(|quantifier| {
                matches!(quantifier, ast::SelectQuantifier::DistinctClause(_))
            })
        {
            return ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::Distinct));
        }
        if select.group_by_clause().is_some() {
            return ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::GroupBy));
        }
        if select.having_clause().is_some() {
            return ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::Having));
        }
        if select.with_clause().is_some() {
            return ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::With));
        }
        if select.limit_clause().is_some()
            || select.offset_clause().is_some()
            || select.fetch_clause().is_some()
        {
            return ViewUpdatabilityOutcome::settled(V::NotUpdatable(R::Limit));
        }
        // An aggregate or window function in the target list makes each row a
        // summary; a set-returning function multiplies rows. An explicit
        // `pg_catalog` aggregate is settled here, an unqualified possible
        // aggregate is settled by the resolver, and a call that is neither
        // might be a set-returning function the analyzer cannot identify.
        let targets = select
            .select_clause()
            .and_then(|clause| clause.target_list())
            .map(|list| list.targets().collect::<Vec<_>>())
            .unwrap_or_default();
        let source = Self::single_source_relation(select);
        let source_name = source.as_ref().ok().cloned();
        let mut aggregate = false;
        let mut window = false;
        let mut unknown_call = false;
        let mut aggregate_candidates: Vec<AggregateCandidateFact> = Vec::new();
        for target in targets.iter() {
            for (call, nested) in Self::target_list_calls(target) {
                if nested && call.over_clause().is_some() {
                    continue;
                }
                if call.over_clause().is_some() {
                    window = true;
                } else if Self::is_pg_catalog_aggregate(&call) {
                    if !nested {
                        aggregate = true;
                    } else if let Some(candidate) =
                        Self::aggregate_candidate(&call, target, true, true)
                        && Self::candidate_may_be_outer(&candidate, source_name.as_deref())
                    {
                        aggregate_candidates.push(candidate);
                    }
                } else if let Some(candidate) =
                    Self::aggregate_candidate(&call, target, nested, false)
                {
                    if !nested || Self::candidate_may_be_outer(&candidate, source_name.as_deref()) {
                        aggregate_candidates.push(candidate);
                    }
                } else if call.expr().is_some() && !nested {
                    // An identifier call the analyzer cannot identify might be
                    // a set-returning function. A keyword form (`EXISTS`,
                    // `ANY`, `substring`, ...) has no callee and never is.
                    unknown_call = true;
                }
            }
        }
        let structural = match &source {
            Ok(whole_row) => {
                // With `check_cols`, PostgreSQL requires at least one updatable
                // column: a star, or a reference to a user column of the base
                // relation.
                if targets.iter().any(|target| {
                    target.star_token().is_some() || Self::is_column_reference(target, whole_row)
                }) {
                    V::Updatable
                } else {
                    V::NotUpdatable(R::NoUpdatableColumns)
                }
            }
            Err(reason) => V::NotUpdatable(*reason),
        };
        // The reading that ignores the unqualified calls still honours an
        // explicit aggregate, which no path can redirect.
        let without_aggregates = if aggregate {
            V::NotUpdatable(R::Aggregate)
        } else if window {
            V::NotUpdatable(R::Window)
        } else if unknown_call {
            V::Unknown
        } else {
            structural
        };
        // PostgreSQL checks aggregates before window functions and before the
        // from-shape, so any aggregate-named call decides the reading that
        // counts them.
        let with_aggregates = if aggregate || !aggregate_candidates.is_empty() {
            V::NotUpdatable(R::Aggregate)
        } else {
            without_aggregates
        };
        ViewUpdatabilityOutcome {
            with_aggregates,
            without_aggregates,
            aggregate_candidates,
            select_source_name: source_name,
        }
    }

    /// Whether a target is a user column of the single base relation. A
    /// whole-row or system-column reference is not, and neither is an
    /// expression.
    pub(super) fn is_column_reference(target: &ast::Target, whole_row: &str) -> bool {
        let Some(expr) = target.expr() else {
            return false;
        };
        let (name, is_qualified) = match expr.unparen() {
            ast::Expr::NameRef(name) => (name.syntax().first_token(), false),
            // `t.a`, `s.t.a`, and `t.*` address the base relation's columns even when
            // the column shares the table's own name (`t.t`); reject composite field
            // accesses like `(col).field` or `t.comp.field`.
            ast::Expr::FieldExpr(field) => {
                let base_matches_relation = match field.base() {
                    Some(ast::Expr::NameRef(base)) => base
                        .syntax()
                        .first_token()
                        .is_some_and(|t| Self::resolve_identifier_token(t.text()) == whole_row),
                    Some(ast::Expr::FieldExpr(inner)) => {
                        matches!(inner.base(), Some(ast::Expr::NameRef(_)))
                            && inner
                                .field()
                                .and_then(|f| f.syntax().first_token())
                                .is_some_and(|t| {
                                    Self::resolve_identifier_token(t.text()) == whole_row
                                })
                    }
                    _ => false,
                };
                if !base_matches_relation {
                    return false;
                }
                if field.star_token().is_some() {
                    return true;
                }
                (
                    field.field().and_then(|field| field.syntax().first_token()),
                    true,
                )
            }
            _ => return false,
        };
        match name {
            Some(token) => {
                let name = Self::resolve_identifier_token(token.text());
                !Self::is_system_column(&name) && (is_qualified || name != whole_row)
            }
            None => false,
        }
    }

    /// The name a bare reference to the single base relation denotes as a
    /// whole row: the table alias when given, otherwise the relation's own
    /// name. Also reports the from clauses PostgreSQL refuses.
    pub(super) fn single_source_relation(
        select: &ast::Select,
    ) -> Result<String, crate::_internal::model::relation::ViewUpdatabilityReason> {
        use crate::_internal::model::relation::ViewUpdatabilityReason as R;
        let Some(from) = select.from_clause() else {
            return Err(R::SingleRelation);
        };
        let mut items = from.items();
        let Some(item) = items.next() else {
            return Err(R::SingleRelation);
        };
        if items.next().is_some() {
            return Err(R::SingleRelation);
        }
        let ast::FromListItem::FromItem(ast::FromItem::RelationFromItem(relation)) = item else {
            return Err(R::SingleRelation);
        };
        if relation.tablesample_clause().is_some() {
            return Err(R::Tablesample);
        }
        if let Some(alias) = relation.alias().and_then(|alias| alias.name()) {
            return alias
                .ident_token()
                .map(|token| Self::resolve_identifier_token(token.text()))
                .ok_or(R::SingleRelation);
        }
        let qualified = relation
            .relation_name_ref()
            .and_then(|name| name.path_ref())
            .and_then(|path| Self::path_ref_to_qualified_name(&path))
            .ok_or(R::SingleRelation)?;
        Ok(qualified.name.resolve())
    }

    /// PostgreSQL's system columns, which a view cannot update.
    pub(super) fn is_system_column(name: &str) -> bool {
        matches!(
            name,
            "tableoid" | "ctid" | "xmin" | "cmin" | "xmax" | "cmax"
        )
    }

    /// Every call a target's expression makes, tagged with whether it sits
    /// inside a nested query. A local nested call belongs to that query; an
    /// aggregate-named call there is only promoted to the view when its
    /// argument consumes the view's source relation.
    pub(super) fn target_list_calls(target: &ast::Target) -> Vec<(ast::CallExpr, bool)> {
        let boundary = target.syntax();
        target
            .syntax()
            .descendants()
            .filter_map(ast::CallExpr::cast)
            .map(|call| {
                let nested = call
                    .syntax()
                    .ancestors()
                    .skip(1)
                    .take_while(|ancestor| ancestor != boundary)
                    .any(|ancestor| {
                        matches!(
                            ancestor.kind(),
                            SyntaxKind::SELECT
                                | SyntaxKind::PAREN_SELECT
                                | SyntaxKind::COMPOUND_SELECT
                                | SyntaxKind::SELECT_INTO
                                | SyntaxKind::VALUES
                                | SyntaxKind::TABLE
                        )
                    });
                (call, nested)
            })
            .collect()
    }

    /// Whether a call spells `pg_catalog.<aggregate>`, which no search path can
    /// redirect to another schema.
    pub(super) fn is_pg_catalog_aggregate(call: &ast::CallExpr) -> bool {
        let Some(qualified) = call.expr().and_then(Self::expr_to_qualified_name) else {
            return false;
        };
        qualified
            .schema
            .is_some_and(|schema| schema.resolve() == "pg_catalog")
            && Self::is_aggregate_name(&qualified.name.resolve())
    }

    /// Candidate facts for a call that spells a built-in aggregate: its name,
    /// argument types, and the references and query scopes needed to tell a
    /// correlated call from a local nested one.
    pub(super) fn aggregate_candidate(
        call: &ast::CallExpr,
        target: &ast::Target,
        nested: bool,
        explicit: bool,
    ) -> Option<AggregateCandidateFact> {
        let qualified = Self::expr_to_qualified_name(call.expr()?)?;
        if explicit {
            if qualified
                .schema
                .as_ref()
                .is_none_or(|schema| schema.resolve() != "pg_catalog")
            {
                return None;
            }
        } else if qualified.schema.is_some() {
            return None;
        }
        let name = qualified.name.resolve();
        if !Self::is_aggregate_name(&name) {
            return None;
        }
        // `count(*)` is a star form with no arguments; a named-notation
        // argument pins a type the visitor cannot see.
        let args = call.arg_list();
        let star = args
            .as_ref()
            .is_some_and(|args| args.star_token().is_some());
        let aggregate_only_clause = if args.as_ref().is_some_and(|args| {
            matches!(
                args.all_or_distinct(),
                Some(ast::AllOrDistinct::Distinct(_))
            )
        }) {
            Some(AggregateOnlyClauseFact::Distinct)
        } else if call.filter_clause().is_some() {
            Some(AggregateOnlyClauseFact::Filter)
        } else if args
            .as_ref()
            .is_some_and(|args| args.args().any(|arg| arg.order_by_clause().is_some()))
        {
            Some(AggregateOnlyClauseFact::OrderBy)
        } else if call.within_clause().is_some() {
            Some(AggregateOnlyClauseFact::WithinGroup)
        } else {
            None
        };
        let mut references = Vec::new();
        let mut contains_subquery = false;
        let arguments = match args {
            Some(args) if !star => args
                .args()
                .map(|arg| {
                    let argument = match arg.func_arg_expr() {
                        Some(ast::FuncArgExpr::Expr(expr)) => {
                            Self::collect_expression_references(
                                &expr,
                                &mut references,
                                &mut contains_subquery,
                            );
                            Self::aggregate_argument(expr)
                        }
                        _ => AggregateArgumentFact::Unknown,
                    };
                    if arg.variadic_token().is_some() {
                        AggregateArgumentFact::Variadic(Box::new(argument))
                    } else {
                        argument
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        let within_group = call
            .within_clause()
            .and_then(|clause| clause.order_by_clause())
            .and_then(|clause| clause.sort_by_list())
            .map(|list| {
                list.sort_bys()
                    .map(|sort| {
                        let Some(expr) = sort.expr() else {
                            return AggregateArgumentFact::Unknown;
                        };
                        Self::collect_expression_references(
                            &expr,
                            &mut references,
                            &mut contains_subquery,
                        );
                        Self::aggregate_argument(expr)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(AggregateCandidateFact {
            name,
            explicit,
            star,
            aggregate_only_clause,
            arguments,
            within_group,
            nested,
            references,
            scopes: if nested {
                Self::query_scopes(target, call)
            } else {
                Vec::new()
            },
            contains_subquery,
        })
    }

    /// One argument of a candidate call, typed as far as the visitor can see
    /// without the schema.
    pub(super) fn aggregate_argument(expr: ast::Expr) -> AggregateArgumentFact {
        use AggregateArgumentFact as A;
        match expr.unparen() {
            // A cast is the type it converts to.
            ast::Expr::CastExpr(cast) => cast
                .ty()
                .map(|ty| A::Typed(ty.syntax().text().to_string()))
                .unwrap_or(A::Unknown),
            ast::Expr::NameRef(name) => A::Column(Self::resolve_identifier_token(
                name.syntax().text().to_string(),
            )),
            // `t.amount` keeps both parts: the base may name the view's source
            // relation or a composite-typed column. `t.*` is not a value.
            ast::Expr::FieldExpr(field) if field.star_token().is_none() => {
                let Some(field_name) = field.field() else {
                    return A::Unknown;
                };
                let base = field
                    .base()
                    .map(Self::aggregate_argument)
                    .unwrap_or(A::Unknown);
                A::Field {
                    base: Box::new(base),
                    field: Self::resolve_identifier_token(field_name.syntax().text().to_string()),
                }
            }
            _ => A::Unknown,
        }
    }

    /// Whether a nested call could reach the view's source relation. A call
    /// whose every reference is bound by an inner range variable stays local;
    /// an unqualified reference or an unbound composite qualifier needs the
    /// resolver's column knowledge.
    fn candidate_may_be_outer(
        candidate: &AggregateCandidateFact,
        source_name: Option<&str>,
    ) -> bool {
        if candidate.contains_subquery {
            return true;
        }
        for reference in &candidate.references {
            if let Some(qualifier) = &reference.qualifier {
                if candidate.scopes.iter().any(|scope| {
                    scope
                        .bindings
                        .iter()
                        .any(|binding| &binding.alias == qualifier)
                }) {
                    continue;
                }
                if source_name == Some(qualifier.as_str()) {
                    return true;
                }
                // An unbound qualifier can name a composite column of the
                // source, so the resolver must decide.
                return true;
            }
            return true;
        }
        false
    }

    /// Every column reference in an expression, without descending into a
    /// nested query or mistaking a cast type or callee for a column.
    fn collect_expression_references(
        expr: &ast::Expr,
        references: &mut Vec<AggregateReferenceFact>,
        contains_subquery: &mut bool,
    ) {
        let root = expr.syntax().clone();
        let mut field_bases = Vec::new();
        let mut field_names = Vec::new();
        let mut callees = Vec::new();
        for node in root.descendants() {
            if Self::is_query_node(&node) {
                *contains_subquery = true;
                continue;
            }
            if let Some(call) = ast::CallExpr::cast(node.clone())
                && let Some(callee) = call.expr()
            {
                callees.push(callee.syntax().clone());
            }
            let Some(field) = ast::FieldExpr::cast(node.clone()) else {
                continue;
            };
            let Some(field_name) = field.field() else {
                continue;
            };
            field_names.push(field_name.syntax().clone());
            let name = Self::resolve_identifier_token(field_name.syntax().text().to_string());
            if let Some(ast::Expr::NameRef(base)) = field.base() {
                field_bases.push(base.syntax().clone());
                let qualifier = Self::resolve_identifier_token(base.syntax().text().to_string());
                references.push(AggregateReferenceFact {
                    qualifier: Some(qualifier),
                    name,
                });
            }
        }
        for node in root.descendants() {
            if Self::is_query_node(&node) {
                continue;
            }
            let Some(name_ref) = ast::NameRef::cast(node.clone()) else {
                continue;
            };
            if field_bases.contains(&node)
                || field_names.contains(&node)
                || callees
                    .iter()
                    .any(|callee| Self::node_within(&node, callee))
            {
                continue;
            }
            if node
                .ancestors()
                .take_while(|ancestor| *ancestor != root)
                .any(|ancestor| ast::Type::cast(ancestor).is_some())
            {
                continue;
            }
            references.push(AggregateReferenceFact {
                qualifier: None,
                name: Self::resolve_identifier_token(name_ref.syntax().text().to_string()),
            });
        }
    }

    fn node_within(node: &squawk_syntax::SyntaxNode, ancestor: &squawk_syntax::SyntaxNode) -> bool {
        node == ancestor || node.ancestors().any(|parent| &parent == ancestor)
    }

    fn is_query_node(node: &squawk_syntax::SyntaxNode) -> bool {
        matches!(
            node.kind(),
            SyntaxKind::SELECT
                | SyntaxKind::PAREN_SELECT
                | SyntaxKind::COMPOUND_SELECT
                | SyntaxKind::SELECT_INTO
                | SyntaxKind::VALUES
                | SyntaxKind::TABLE
        )
    }

    /// Query levels between a nested call and the view's target list, innermost
    /// first.
    fn query_scopes(target: &ast::Target, call: &ast::CallExpr) -> Vec<AggregateScopeFact> {
        let boundary = target.syntax();
        call.syntax()
            .ancestors()
            .skip(1)
            .take_while(|node| node != boundary)
            .filter_map(ast::Select::cast)
            .map(Self::scope_for_select)
            .collect()
    }

    fn scope_for_select(select: ast::Select) -> AggregateScopeFact {
        let mut scope = AggregateScopeFact {
            bindings: Vec::new(),
            unknown: false,
        };
        if let Some(from) = select.from_clause() {
            for item in from.items() {
                Self::collect_scope_item(&item, &mut scope);
            }
        }
        scope
    }

    /// Collects relation aliases from one `FROM` item, recursing through joins
    /// and marking subqueries or unknown items unresolved.
    pub(super) fn collect_scope_item(item: &ast::FromListItem, scope: &mut AggregateScopeFact) {
        match item {
            ast::FromListItem::JoinExpr(join) => {
                if let Some(item) = join.from_list_item() {
                    Self::collect_scope_item(&item, scope);
                }
                if let Some(item) = join.join().and_then(|join| join.from_list_item()) {
                    Self::collect_scope_item(&item, scope);
                }
            }
            ast::FromListItem::FromItem(item) => match item {
                ast::FromItem::RelationFromItem(relation) => {
                    let alias_node = relation.alias();
                    let alias = Self::from_alias_name(alias_node.as_ref());
                    let column_aliases = Self::from_alias_column_names(alias_node.as_ref());
                    let relation_name = relation
                        .relation_name_ref()
                        .and_then(|name| name.path_ref())
                        .and_then(|path| Self::path_ref_to_qualified_name(&path));
                    match (alias, relation_name) {
                        (Some(alias), Some(relation)) => {
                            scope.bindings.push(AggregateBindingFact {
                                alias,
                                relation: Some(relation),
                                column_aliases,
                            });
                        }
                        (Some(alias), None) => {
                            scope.bindings.push(AggregateBindingFact {
                                alias,
                                relation: None,
                                column_aliases,
                            });
                            scope.unknown = true;
                        }
                        (None, Some(relation)) => {
                            scope.bindings.push(AggregateBindingFact {
                                alias: relation.name.resolve(),
                                relation: Some(relation),
                                column_aliases,
                            });
                        }
                        (None, None) => scope.unknown = true,
                    }
                }
                ast::FromItem::ParenFromItem(paren) => {
                    let alias_node = paren.alias();
                    if let Some(alias) = Self::from_alias_name(alias_node.as_ref()) {
                        scope.bindings.push(AggregateBindingFact {
                            alias,
                            relation: None,
                            column_aliases: Self::from_alias_column_names(alias_node.as_ref()),
                        });
                    }
                    scope.unknown = true;
                }
                item => {
                    let alias_node = item.alias();
                    if let Some(alias) = Self::from_alias_name(alias_node.as_ref()) {
                        scope.bindings.push(AggregateBindingFact {
                            alias,
                            relation: None,
                            column_aliases: Self::from_alias_column_names(alias_node.as_ref()),
                        });
                    }
                    scope.unknown = true;
                }
            },
        }
    }

    fn from_alias_name(alias: Option<&ast::FromAlias>) -> Option<String> {
        alias
            .and_then(|alias| alias.name())
            .and_then(|name| name.ident_token())
            .map(|token| Self::resolve_identifier_token(token.text()))
    }

    fn from_alias_column_names(alias: Option<&ast::FromAlias>) -> Vec<String> {
        match alias.and_then(|a| a.columns()) {
            Some(ast::FromAliasColumns::ColumnList(list)) => list
                .column_names()
                .filter_map(|name| Some(Self::resolve_identifier_token(name.ident_token()?.text())))
                .collect(),
            _ => Vec::new(),
        }
    }

    pub(super) fn name_ref_is_quoted(name_ref: &ast::NameRef) -> bool {
        name_ref
            .syntax()
            .first_token()
            .is_some_and(|t| t.text().starts_with('"'))
    }

    pub(super) fn name_ref_in_select_or_where(
        name_ref: &ast::NameRef,
        select_syntax: &squawk_syntax::SyntaxNode,
    ) -> bool {
        name_ref
            .syntax()
            .ancestors()
            .skip(1)
            .take_while(|a| a != select_syntax)
            .any(|a| {
                ast::SelectClause::can_cast(a.kind())
                    || ast::WhereClause::can_cast(a.kind())
                    || ast::HavingClause::can_cast(a.kind())
                    || ast::FromClause::can_cast(a.kind())
            })
    }

    pub(super) fn name_ref_in_group_by(
        name_ref: &ast::NameRef,
        select_syntax: &squawk_syntax::SyntaxNode,
    ) -> bool {
        name_ref
            .syntax()
            .ancestors()
            .skip(1)
            .take_while(|a| a != select_syntax)
            .any(|a| ast::GroupByClause::can_cast(a.kind()))
    }

    pub(super) fn name_ref_is_standalone_sort_key(
        name_ref: &ast::NameRef,
        select_syntax: &squawk_syntax::SyntaxNode,
    ) -> bool {
        name_ref
            .syntax()
            .parent()
            .is_some_and(|p| ast::SortBy::can_cast(p.kind()))
            && name_ref
                .syntax()
                .ancestors()
                .skip(1)
                .take_while(|a| a != select_syntax)
                .any(|a| ast::OrderByClause::can_cast(a.kind()))
    }

    /// Returns `true` when `node` sits inside a non-`LATERAL` subquery in the `FROM` clause of
    /// `anc_select`, where sibling and outer `FROM` items of `anc_select` are not in scope.
    pub(super) fn is_inside_non_lateral_from_of_select(
        node: &squawk_syntax::SyntaxNode,
        anc_select: &ast::Select,
    ) -> bool {
        let Some(from_clause) = anc_select.from_clause() else {
            return false;
        };
        let from_syn = from_clause.syntax();
        if !node.ancestors().any(|a| &a == from_syn) {
            return false;
        }
        for anc in node.ancestors().take_while(|a| a != from_syn) {
            if let Some(pfi) = ast::ParenFromItem::cast(anc.clone()) {
                return pfi.lateral_token().is_none();
            }
            if ast::OnClause::can_cast(anc.kind()) {
                return false;
            }
        }
        false
    }

    /// Collects the target table alias and any `FROM`/`USING` relation bindings exposed by an
    /// enclosing `UPDATE`, `DELETE`, `INSERT`, or `MERGE` statement.
    pub(super) fn collect_dml_target_and_source_bindings(
        dml_node: &squawk_syntax::SyntaxNode,
    ) -> Vec<AggregateBindingFact> {
        let mut bindings = Vec::new();
        if let Some(update) = ast::Update::cast(dml_node.clone()) {
            if let Some(rel_qname) = update
                .relation_name()
                .and_then(|rn| rn.relation_name_ref())
                .and_then(|rnr| rnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            {
                let alias = update
                    .alias()
                    .and_then(|a| a.name())
                    .and_then(|n| n.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                    .unwrap_or_else(|| rel_qname.name.resolve());
                bindings.push(AggregateBindingFact {
                    alias,
                    relation: Some(rel_qname),
                    column_aliases: Vec::new(),
                });
            }
            if let Some(from) = update.from_clause() {
                let mut sc = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                for item in from.items() {
                    Self::collect_scope_item(&item, &mut sc);
                }
                bindings.extend(sc.bindings);
            }
        } else if let Some(delete) = ast::Delete::cast(dml_node.clone()) {
            if let Some(rel_qname) = delete
                .relation_name()
                .and_then(|rn| rn.relation_name_ref())
                .and_then(|rnr| rnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            {
                let alias = delete
                    .alias()
                    .and_then(|a| a.name())
                    .and_then(|n| n.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                    .unwrap_or_else(|| rel_qname.name.resolve());
                bindings.push(AggregateBindingFact {
                    alias,
                    relation: Some(rel_qname),
                    column_aliases: Vec::new(),
                });
            }
            if let Some(using) = delete.using_clause() {
                let mut sc = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                for item in using.items() {
                    Self::collect_scope_item(&item, &mut sc);
                }
                bindings.extend(sc.bindings);
            }
        } else if let Some(insert) = ast::Insert::cast(dml_node.clone()) {
            if let Some(rel_qname) = insert
                .relation_name_ref()
                .and_then(|rnr| rnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            {
                let alias = insert
                    .alias()
                    .and_then(|a| a.name())
                    .and_then(|n| n.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                    .unwrap_or_else(|| rel_qname.name.resolve());
                bindings.push(AggregateBindingFact {
                    alias,
                    relation: Some(rel_qname),
                    column_aliases: Vec::new(),
                });
            }
        } else if let Some(merge) = ast::Merge::cast(dml_node.clone()) {
            if let Some(rel_qname) = merge
                .table_relation_name()
                .and_then(|trn| trn.table_name_ref())
                .and_then(|tnr| tnr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            {
                let alias = merge
                    .alias()
                    .and_then(|a| a.name())
                    .and_then(|n| n.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                    .unwrap_or_else(|| rel_qname.name.resolve());
                bindings.push(AggregateBindingFact {
                    alias,
                    relation: Some(rel_qname),
                    column_aliases: Vec::new(),
                });
            }
            if let Some(item) = merge.using_on_clause().and_then(|u| u.from_list_item()) {
                let mut sc = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                Self::collect_scope_item(&item, &mut sc);
                bindings.extend(sc.bindings);
            }
        }
        bindings
    }

    /// Collects relation bindings from enclosing `SELECT` and DML scopes that are visible to a
    /// correlated subquery, respecting non-`LATERAL` `FROM` boundaries and `INSERT ... SELECT` isolation.
    pub(super) fn collect_enclosing_select_bindings(
        select_syntax: &squawk_syntax::SyntaxNode,
        root_syntax: &squawk_syntax::SyntaxNode,
    ) -> Vec<(AggregateBindingFact, std::collections::HashSet<String>)> {
        let mut bindings = Vec::new();
        for anc in select_syntax
            .ancestors()
            .skip(1)
            .take_while(|a| a != root_syntax)
        {
            if let Some(anc_sel) = ast::Select::cast(anc.clone()) {
                if Self::is_inside_non_lateral_from_of_select(select_syntax, &anc_sel) {
                    continue;
                }
                let anc_ctes = Self::visible_cte_names_at(anc_sel.syntax());
                let mut anc_scope = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                if let Some(from) = anc_sel.from_clause() {
                    for item in from.items() {
                        Self::collect_scope_item(&item, &mut anc_scope);
                    }
                }
                for b in anc_scope.bindings {
                    bindings.push((b, anc_ctes.clone()));
                }
            } else if ast::Update::can_cast(anc.kind())
                || ast::Delete::can_cast(anc.kind())
                || ast::Insert::can_cast(anc.kind())
                || ast::Merge::can_cast(anc.kind())
            {
                if let Some(ins) = ast::Insert::cast(anc.clone())
                    && let Some(src) = ins.insert_source()
                    && select_syntax.ancestors().any(|a| &a == src.syntax())
                {
                    continue;
                }
                for b in Self::collect_dml_target_and_source_bindings(&anc) {
                    bindings.push((b, std::collections::HashSet::new()));
                }
            }
        }
        bindings
    }

    /// Returns the set of CTE names (`WITH ...`) in scope at `node`, enforcing forward-only
    /// visibility for non-recursive `WITH` clauses.
    pub(super) fn visible_cte_names_at(
        node: &squawk_syntax::SyntaxNode,
    ) -> std::collections::HashSet<String> {
        let ancestors: Vec<squawk_syntax::SyntaxNode> = node.ancestors().collect();
        let mut visible = std::collections::HashSet::new();
        for anc in &ancestors {
            let mut with_clauses: Vec<ast::WithClause> =
                anc.children().filter_map(ast::WithClause::cast).collect();
            if ast::CompoundSelect::can_cast(anc.kind()) {
                let mut leftmost = anc.first_child();
                while let Some(node) = leftmost
                    .clone()
                    .filter(|n| ast::CompoundSelect::can_cast(n.kind()))
                {
                    leftmost = node.first_child();
                }
                if let Some(first_sel) = leftmost.and_then(ast::Select::cast)
                    && let Some(wc) = first_sel.with_clause()
                {
                    with_clauses.push(wc);
                }
            }
            for wc in with_clauses {
                let is_recursive = wc.recursive_token().is_some();
                if is_recursive {
                    for wt in wc.with_tables() {
                        if let Some(token) = wt.name().and_then(|n| n.syntax().first_token()) {
                            visible.insert(Self::resolve_identifier_token(token.text()));
                        }
                    }
                    continue;
                }
                let enclosing_wt = ancestors
                    .iter()
                    .find(|a| a.parent().as_ref() == Some(wc.syntax()))
                    .and_then(|a| ast::WithTable::cast(a.clone()));
                for wt in wc.with_tables() {
                    if let Some(ref current_wt) = enclosing_wt
                        && wt.syntax() == current_wt.syntax()
                    {
                        break;
                    }
                    if let Some(token) = wt.name().and_then(|n| n.syntax().first_token()) {
                        visible.insert(Self::resolve_identifier_token(token.text()));
                    }
                }
            }
        }
        visible
    }

    /// Resolves a dotted `FieldExpr` chain (`table.col`, `schema.table.col`, `table.comp.sub`,
    /// `schema.table.comp.sub`, `table.*`, `schema.table.*`) at its outermost node only.
    pub(super) fn resolve_field_expr_reference(
        field: &ast::FieldExpr,
        root: &squawk_syntax::SyntaxNode,
    ) -> Option<crate::_internal::analysis::facts::RoutineRelationReferenceFact> {
        if let Some(parent_field) = field.syntax().parent().and_then(ast::FieldExpr::cast)
            && parent_field
                .base()
                .is_some_and(|b| b.syntax() == field.syntax())
        {
            return None;
        }

        let ends_with_star = field.star_token().is_some();
        let mut segments = Vec::new();
        if !ends_with_star {
            let leaf = field
                .field()?
                .syntax()
                .first_token()
                .map(|t| Self::resolve_identifier_token(t.text()))?;
            segments.push(leaf);
        }
        let mut current_base = field.base()?;
        loop {
            match current_base {
                ast::Expr::NameRef(name_ref) => {
                    let seg = name_ref
                        .syntax()
                        .first_token()
                        .map(|t| Self::resolve_identifier_token(t.text()))?;
                    segments.push(seg);
                    break;
                }
                ast::Expr::FieldExpr(inner) => {
                    if inner.star_token().is_some() {
                        return None;
                    }
                    let seg = inner
                        .field()?
                        .syntax()
                        .first_token()
                        .map(|t| Self::resolve_identifier_token(t.text()))?;
                    segments.push(seg);
                    current_base = inner.base()?;
                }
                _ => return None,
            }
        }
        segments.reverse();

        // Try 3-part `schema.table.col[.sub...]` or `schema.table.*` first.
        let three_part = if segments.len() >= 3 || (segments.len() == 2 && ends_with_star) {
            Self::resolve_field_binding_in_scopes(
                field.syntax(),
                root,
                Some(&segments[0]),
                &segments[1],
            )
            .map(|(binding, ctes)| {
                let col = if segments.len() == 2 && ends_with_star {
                    "\0*".to_string()
                } else {
                    binding.map_column(&segments[2])
                };
                (binding, ctes, col)
            })
        } else {
            None
        };

        // Fall back to 2-part `alias.col[.sub...]` or `alias.*`.
        let resolved = three_part.or_else(|| {
            if segments.len() >= 2 || (segments.len() == 1 && ends_with_star) {
                Self::resolve_field_binding_in_scopes(field.syntax(), root, None, &segments[0]).map(
                    |(binding, ctes)| {
                        let col = if segments.len() == 1 && ends_with_star {
                            "\0*".to_string()
                        } else {
                            binding.map_column(&segments[1])
                        };
                        (binding, ctes, col)
                    },
                )
            } else {
                None
            }
        });

        let (binding, binding_ctes, col_name) = resolved?;
        let rel_qname = binding.relation?;
        if rel_qname.schema.is_none() && binding_ctes.contains(&rel_qname.name.resolve()) {
            return None;
        }
        Some(
            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                relation: rel_qname,
                column: Some(col_name),
            },
        )
    }

    fn find_matching_scope_binding(
        bindings: Vec<AggregateBindingFact>,
        schema: Option<&str>,
        qualifier: &str,
    ) -> Option<AggregateBindingFact> {
        let Some(schema) = schema else {
            return bindings.into_iter().find(|b| b.alias == qualifier);
        };
        let mut fallback = None;
        for binding in bindings {
            if binding.alias != qualifier {
                continue;
            }
            if let Some(ref rel) = binding.relation {
                if rel.name.resolve() != qualifier {
                    continue;
                }
                if rel.schema.as_ref().is_some_and(|s| s.resolve() == schema) {
                    return Some(binding);
                }
                if rel.schema.is_none() && fallback.is_none() {
                    fallback = Some(binding);
                }
            }
        }
        fallback
    }

    /// Resolves a table or alias qualifier (`alias.col` or `schema.table.col`) by walking outward
    /// from the innermost enclosing `SELECT` or DML scope up to `root_syntax`.
    pub(super) fn resolve_field_binding_in_scopes(
        field_syntax: &squawk_syntax::SyntaxNode,
        root_syntax: &squawk_syntax::SyntaxNode,
        schema: Option<&str>,
        qualifier: &str,
    ) -> Option<(AggregateBindingFact, std::collections::HashSet<String>)> {
        for anc in field_syntax.ancestors().take_while(|a| a != root_syntax) {
            if let Some(anc_sel) = ast::Select::cast(anc.clone()) {
                if field_syntax != anc_sel.syntax()
                    && Self::is_inside_non_lateral_from_of_select(field_syntax, &anc_sel)
                {
                    continue;
                }
                let mut scope = AggregateScopeFact {
                    bindings: Vec::new(),
                    unknown: false,
                };
                if let Some(from) = anc_sel.from_clause() {
                    for item in from.items() {
                        Self::collect_scope_item(&item, &mut scope);
                    }
                }
                if let Some(binding) =
                    Self::find_matching_scope_binding(scope.bindings, schema, qualifier)
                {
                    return Some((binding, Self::visible_cte_names_at(anc_sel.syntax())));
                }
            } else if (ast::Update::can_cast(anc.kind())
                || ast::Delete::can_cast(anc.kind())
                || ast::Insert::can_cast(anc.kind())
                || ast::Merge::can_cast(anc.kind()))
                && let Some(binding) = Self::find_matching_scope_binding(
                    Self::collect_dml_target_and_source_bindings(&anc),
                    schema,
                    qualifier,
                )
            {
                return Some((binding, std::collections::HashSet::new()));
            }
        }
        None
    }

    pub(super) fn is_aggregate_name(name: &str) -> bool {
        BUILTIN_AGGREGATES.contains(&name)
    }

    /// The qualified name a cast target writes.
    pub(super) fn qualified_name_from_type(
        cast_type: &ast::Type,
    ) -> Option<crate::_internal::analysis::facts::CastTypeReferenceFact> {
        let mut ty = cast_type.clone();
        let mut array_dimensions = 0;
        while let ast::Type::ArrayType(array) = ty {
            array_dimensions += 1;
            ty = array.ty()?;
        }
        let mut name = Self::path_ref_to_qualified_name(&ty.path_ref()?)?;
        if array_dimensions > 0 {
            name.name = Ident::new(
                format!("{}{}", name.name.text, "[]".repeat(array_dimensions)),
                name.name.quoted,
            );
        }
        Some(crate::_internal::analysis::facts::CastTypeReferenceFact { name })
    }

    /// The routines a view calls, wherever they appear in the query.
    ///
    /// The whole query is scanned rather than the target list alone, because
    /// PostgreSQL records the dependency from anywhere in the definition —
    /// `WHERE`, `HAVING`, `JOIN ... ON` and the grouping clauses all hold one.
    /// The types a view body casts to, which a drop of that type must clear.
    pub(crate) fn extract_view_cast_types(
        syntax: &squawk_syntax::SyntaxNode,
    ) -> Vec<crate::_internal::analysis::facts::CastTypeReferenceFact> {
        let mut references: Vec<crate::_internal::analysis::facts::CastTypeReferenceFact> =
            Vec::new();
        for cast in syntax.descendants().filter_map(ast::CastExpr::cast) {
            let Some(cast_type) = cast.ty() else { continue };
            let Some(reference) = Self::qualified_name_from_type(&cast_type) else {
                continue;
            };
            if !references.contains(&reference) {
                references.push(reference);
            }
        }
        references
    }

    /// The routine and cast references a view query makes.
    pub(crate) fn extract_view_routines(
        syntax: &squawk_syntax::SyntaxNode,
    ) -> Vec<crate::_internal::analysis::facts::RoutineReferenceFact> {
        let mut references: Vec<crate::_internal::analysis::facts::RoutineReferenceFact> =
            Vec::new();
        for call in syntax.descendants().filter_map(ast::CallExpr::cast) {
            let Some(expr) = call.expr() else {
                continue;
            };
            let Some(qualified) = Self::expr_to_qualified_name(expr) else {
                continue;
            };
            // PostgreSQL handles these unquoted, unqualified SQL-standard forms as
            // grammar expressions rather than pg_proc routines.
            if qualified.schema.is_none()
                && !qualified.name.quoted
                && matches!(
                    qualified.name.text.as_str(),
                    "coalesce" | "nullif" | "greatest" | "least" | "grouping"
                )
            {
                continue;
            }
            // Argument types are stated only for plain column references,
            // which are the arguments whose type the source relation fixes.
            // A qualified column reference is not one of them.
            let argument_types = call.arg_list().and_then(|args| {
                args.args()
                    .map(|argument| match argument.expr() {
                        Some(ast::Expr::NameRef(column)) => Some(Self::resolve_identifier_token(
                            column.syntax().first_token()?.text(),
                        )),
                        _ => None,
                    })
                    .collect::<Option<Vec<String>>>()
            });
            let args_ref = call.arg_list();
            let aggregate_only_clause = if args_ref.as_ref().is_some_and(|args| {
                matches!(
                    args.all_or_distinct(),
                    Some(ast::AllOrDistinct::Distinct(_))
                )
            }) {
                Some(AggregateOnlyClauseFact::Distinct)
            } else if call.filter_clause().is_some() {
                Some(AggregateOnlyClauseFact::Filter)
            } else if args_ref
                .as_ref()
                .is_some_and(|args| args.args().any(|arg| arg.order_by_clause().is_some()))
            {
                Some(AggregateOnlyClauseFact::OrderBy)
            } else if call.within_clause().is_some() {
                Some(AggregateOnlyClauseFact::WithinGroup)
            } else {
                None
            };
            let arg_count = if call.within_clause().is_some() {
                None
            } else {
                args_ref.as_ref().and_then(|args| {
                    let mut count = 0usize;
                    for arg in args.args() {
                        arg.expr()?;
                        count += 1;
                    }
                    Some(count)
                })
            };
            let reference = crate::_internal::analysis::facts::RoutineReferenceFact {
                name: qualified,
                argument_types,
                arg_count,
                aggregate_only_clause,
            };
            if !references.contains(&reference) {
                references.push(reference);
            }
        }
        references
    }

    /// The source relation and target list of a query that selects from a
    /// single plain relation.
    ///
    /// Only a plain `SELECT` exposes a target list. Compound, parenthesized
    /// and `VALUES` queries still create the relation, but its columns are
    /// then unknown, so the projection is left incomplete.
    pub(super) fn extract_single_source_projection(
        query: Option<ast::SelectVariant>,
    ) -> (
        Option<QualifiedName>,
        Option<Vec<crate::_internal::analysis::facts::SelectOutputFact>>,
    ) {
        match query {
            Some(ast::SelectVariant::Select(select)) => {
                let (source, source_binding) = select
                    .from_clause()
                    .and_then(|from| {
                        let mut items = from.items();
                        let item = items.next()?;
                        if items.next().is_some() {
                            return None;
                        }
                        let ast::FromListItem::FromItem(ast::FromItem::RelationFromItem(relation)) =
                            item
                        else {
                            return None;
                        };
                        if relation.tablesample_clause().is_some() {
                            return None;
                        }
                        let qname = relation
                            .relation_name_ref()?
                            .path_ref()
                            .and_then(|path| Self::path_ref_to_qualified_name(&path))?;
                        let binding = relation
                            .alias()
                            .and_then(|a| a.name())
                            .and_then(|n| n.syntax().first_token())
                            .map(|tok| Self::resolve_identifier_token(tok.text()))
                            .unwrap_or_else(|| qname.name.resolve());
                        Some((qname, binding))
                    })
                    .map_or((None, None), |(q, b)| (Some(q), Some(b)));
                let outputs = select.select_clause().and_then(|clause| {
                    Self::extract_select_outputs(&clause, source_binding.as_deref())
                });
                (source, outputs)
            }
            _ => (None, None),
        }
    }

    /// Extracts an `ALTER VIEW` statement.
    pub(super) fn extract_alter_view(node: &ast::AlterView) -> Option<StatementFact> {
        let path = node.view_ref()?.path_ref()?;
        let mut actions = node.actions();
        let action_node = actions.next()?;
        if actions.next().is_some() {
            return None;
        }
        Some(StatementFact::AlterView {
            name: Self::path_ref_to_qualified_name(&path)?,
            action: Self::extract_alter_view_action(action_node)?,
            if_exists: node.if_exists().is_some(),
        })
    }

    /// Extracts a single `ALTER VIEW` action (`RENAME TO`, `OWNER TO`, `SET SCHEMA`, column default, rename column, or reloptions).
    pub(super) fn extract_alter_view_action(
        action_node: ast::AlterViewAction,
    ) -> Option<crate::_internal::analysis::facts::AlterViewAction> {
        Some(match action_node {
            ast::AlterViewAction::ViewRenameTo(rt) => {
                let new_name_node = rt.view()?.path()?;
                crate::_internal::analysis::facts::AlterViewAction::RenameTo {
                    new_name: Self::path_to_qualified_name(&new_name_node)?.name,
                }
            }
            ast::AlterViewAction::OwnerTo(ot) => {
                crate::_internal::analysis::facts::AlterViewAction::OwnerTo {
                    new_owner: Self::extract_role(&ot.role_ref()?),
                }
            }
            ast::AlterViewAction::SetSchema(ss) => {
                let token = ss.schema_ref()?.syntax().first_token()?;
                crate::_internal::analysis::facts::AlterViewAction::SetSchema {
                    new_schema: Self::resolve_identifier_token(token.text()),
                }
            }
            ast::AlterViewAction::AlterViewColumn(avc) => {
                let col_token = avc.name()?.ident_token()?;
                let column = Self::resolve_identifier_token(col_token.text());
                match avc.alter_view_column_action()? {
                    ast::AlterViewColumnAction::SetDefault(sd) => {
                        crate::_internal::analysis::facts::AlterViewAction::SetDefault {
                            column,
                            default: sd.expr().map(
                                crate::_internal::analysis::expr_visitor::ExprVisitor::convert,
                            ),
                        }
                    }
                    ast::AlterViewColumnAction::DropDefault(_) => {
                        crate::_internal::analysis::facts::AlterViewAction::DropDefault { column }
                    }
                }
            }
            ast::AlterViewAction::RenameColumn(rc) => {
                let from_token = rc.column_name_ref()?.ident_token()?;
                let from = Self::identifier_from_token(from_token.text());

                let to_token = rc.column_name()?.ident_token()?;
                let to = Self::identifier_from_token(to_token.text());

                crate::_internal::analysis::facts::AlterViewAction::RenameColumn { from, to }
            }
            ast::AlterViewAction::SetOptions(so) => {
                crate::_internal::analysis::facts::AlterViewAction::SetOptions {
                    options: Self::extract_attribute_list(so.attribute_list()),
                }
            }
            ast::AlterViewAction::ResetOptions(ro) => {
                crate::_internal::analysis::facts::AlterViewAction::ResetOptions {
                    options: Self::extract_attribute_options_raw(ro.attribute_list())
                        .unwrap_or_default(),
                }
            }
        })
    }

    /// Extracts a `CREATE MATERIALIZED VIEW` statement, its options, projection, and dependencies.
    pub(super) fn extract_create_materialized_view(
        node: &CreateMaterializedView,
    ) -> Option<StatementFact> {
        let path = node.view()?.path()?;
        let query = node.query();
        let is_fromless_select = matches!(
            &query,
            Some(ast::SelectVariant::Select(select)) if select.from_clause().is_none()
        );
        let (select_source, select_outputs) = Self::extract_single_source_projection(query);
        let projection_was_complete = select_outputs.is_some();
        let select_outputs = select_outputs.unwrap_or_default();
        let fromless_complete = is_fromless_select
            && projection_was_complete
            && !select_outputs.is_empty()
            && select_outputs.iter().all(|o| {
                matches!(
                    o,
                    crate::_internal::analysis::facts::SelectOutputFact::Typed { .. }
                )
            });
        Some(StatementFact::CreateMaterializedView {
            name: Self::path_to_qualified_name(&path)?,
            depends_on: Self::extract_view_dependencies(node.syntax()),
            if_not_exists: node.if_not_exists().is_some(),
            with_no_data: node
                .data_option()
                .is_some_and(|option| matches!(option, ast::DataOption::WithNoData(_))),
            column_list: node
                .column_list()
                .map(|list| {
                    list.column_names()
                        .filter_map(|name| {
                            Some(Self::resolve_identifier_token(name.ident_token()?.text()))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            access_method: node
                .using_method()
                .and_then(|method| method.access_method_ref())
                .and_then(|reference| reference.ident_token())
                .map(|token| Self::resolve_identifier_token(token.text())),
            tablespace: node
                .tablespace_clause()
                .and_then(|clause| clause.tablespace_ref())
                .and_then(|reference| reference.ident_token())
                .map(|token| Self::resolve_identifier_token(token.text())),
            options: node
                .with_params()
                .and_then(|params| params.attribute_list())
                .map(|attribute_list| Self::extract_attribute_list(Some(attribute_list)))
                .unwrap_or_default(),
            select_projection_complete: (select_source.is_some() && projection_was_complete)
                || fromless_complete,
            select_outputs,
            select_source,
            routines: Self::extract_view_routines(node.syntax()),
            cast_types: Self::extract_view_cast_types(node.syntax()),
            column_dependencies: Self::extract_view_column_dependencies(node.syntax()),
        })
    }

    /// Extracts an `ALTER MATERIALIZED VIEW` statement.
    pub(super) fn extract_alter_materialized_view(
        node: &ast::AlterMaterializedView,
    ) -> Option<StatementFact> {
        let path = node.view_ref()?.path_ref()?;
        // An action the model does not represent makes the whole statement
        // opaque, rather than silently applying the remaining actions.
        let actions: Option<Vec<_>> = node
            .action()
            .map(Self::extract_alter_materialized_view_action)
            .collect();
        Some(StatementFact::AlterMaterializedView {
            name: Self::path_ref_to_qualified_name(&path)?,
            actions: actions?,
            if_exists: node.if_exists().is_some(),
        })
    }

    /// Extracts a single `ALTER MATERIALIZED VIEW` action (`RENAME TO`, `SET SCHEMA`, `RENAME COLUMN`, extension dependency, or table action).
    pub(super) fn extract_alter_materialized_view_action(
        action_node: ast::AlterMaterializedViewAction,
    ) -> Option<crate::_internal::analysis::facts::AlterMaterializedViewActionFact> {
        Some(match action_node {
            ast::AlterMaterializedViewAction::ViewRenameTo(rt) => {
                let segment = rt.view()?.path()?.segment()?;
                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::RenameTo {
                    new_name: Self::identifier_from_name(segment.text(), segment.is_quoted()),
                }
            }
            ast::AlterMaterializedViewAction::SetSchema(ss) => {
                let token = ss.schema_ref()?.syntax().first_token()?;
                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetSchema {
                    new_schema: Self::resolve_identifier_token(token.text()),
                }
            }
            ast::AlterMaterializedViewAction::RenameColumn(rc) => {
                let from_token = rc.column_name_ref()?.ident_token()?;
                let from = Self::identifier_from_token(from_token.text());

                let to_token = rc.column_name()?.ident_token()?;
                let to = Self::identifier_from_token(to_token.text());

                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::RenameColumn {
                    from,
                    to,
                }
            }
            ast::AlterMaterializedViewAction::DependsOnExtension(d) => {
                let ext_token = d.extension_ref()?.ident_token()?;
                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::DependsOnExtension {
                    extension_name: Self::identifier_from_token(ext_token.text()),
                }
            }
            ast::AlterMaterializedViewAction::NoDependsOnExtension(nd) => {
                let ext_token = nd.extension_ref()?.ident_token()?;
                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::NoDependsOnExtension {
                    extension_name: Self::identifier_from_token(ext_token.text()),
                }
            }
            ast::AlterMaterializedViewAction::AlterTableAction(ata) => {
                match ata {
                    ast::AlterTableAction::SetOptions(so) => {
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetOptions {
                            options: Self::extract_attribute_list(so.attribute_list()),
                        }
                    }
                    ast::AlterTableAction::ResetOptions(ro) => {
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::ResetOptions {
                            options: Self::extract_attribute_options_raw(ro.attribute_list())
                                .unwrap_or_default(),
                        }
                    }
                    ast::AlterTableAction::ClusterOn(co) => {
                        let idx_path = co.index_ref()?.path_ref()?;
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::ClusterOn {
                            index_name: Self::path_ref_to_qualified_name(&idx_path)?.name,
                        }
                    }
                    ast::AlterTableAction::SetWithoutCluster(_) => {
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetWithoutCluster
                    }
                    ast::AlterTableAction::SetTablespace(st) => {
                        let ts = st.tablespace_ref()?.ident_token()?;
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetTablespace {
                            new_tablespace: Self::identifier_from_token(ts.text()),
                        }
                    }
                    ast::AlterTableAction::SetAccessMethod(sam) => {
                        let am = sam.access_method_ref()?.ident_token()?;
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetAccessMethod {
                            new_access_method: Self::identifier_from_token(am.text()),
                        }
                    }
                    ast::AlterTableAction::AlterColumn(ac) => {
                        let col_name_ref = ac.column_name_ref()?;
                        let col_name = Self::resolve_identifier_token(col_name_ref.ident_token()?.text());
                        match ac.option()? {
                            ast::AlterColumnOption::SetStorage(ss) => {
                                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetStorage {
                                    column: col_name,
                                    storage: ss.storage_mode()?.syntax().text().to_string(),
                                }
                            }
                            ast::AlterColumnOption::SetCompression(sc) => {
                                crate::_internal::analysis::facts::AlterMaterializedViewActionFact::SetCompression {
                                    column: col_name,
                                    compression: sc.compression_method_name()?.syntax().text().to_string(),
                                }
                            }
                            _ => return None,
                        }
                    }
                    ast::AlterTableAction::OwnerTo(ot) => {
                        crate::_internal::analysis::facts::AlterMaterializedViewActionFact::OwnerTo {
                            new_owner: Self::extract_role(&ot.role_ref()?),
                        }
                    }
                    _ => return None,
                }
            }
        })
    }

    /// Extracts a `REFRESH MATERIALIZED VIEW` statement.
    pub(super) fn extract_refresh(node: &ast::Refresh) -> Option<StatementFact> {
        let path = node.view_ref()?.path_ref()?;
        Some(StatementFact::RefreshMaterializedView {
            name: Self::path_ref_to_qualified_name(&path)?,
            concurrently: node.concurrently_token().is_some(),
            with_no_data: node
                .data_option()
                .is_some_and(|option| matches!(option, ast::DataOption::WithNoData(_))),
        })
    }

    /// Extracts a `DROP VIEW` statement.
    pub(super) fn extract_drop_view(node: &DropView) -> Option<StatementFact> {
        let names: Vec<QualifiedName> = node
            .view_refs()
            .filter_map(|r| r.path_ref())
            .filter_map(|p| Self::path_ref_to_qualified_name(&p))
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropView {
            names,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        })
    }

    /// Extracts a `DROP MATERIALIZED VIEW` statement.
    pub(super) fn extract_drop_materialized_view(
        node: &DropMaterializedView,
    ) -> Option<StatementFact> {
        let names: Vec<QualifiedName> = node
            .view_refs()
            .filter_map(|r| r.path_ref())
            .filter_map(|p| Self::path_ref_to_qualified_name(&p))
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropMaterializedView {
            names,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        })
    }

    /// Collect relation and column dependencies referenced inside a view or
    /// materialized-view query.
    pub(super) fn extract_view_column_dependencies(
        syntax: &squawk_syntax::SyntaxNode,
    ) -> Vec<crate::_internal::analysis::facts::RoutineRelationReferenceFact> {
        let has_intermediate_select =
            |node: &squawk_syntax::SyntaxNode, limit: &squawk_syntax::SyntaxNode| -> bool {
                node.ancestors()
                    .skip(1)
                    .take_while(|a| a != limit)
                    .any(|a| ast::Select::can_cast(a.kind()))
            };
        let mut relations: Vec<crate::_internal::analysis::facts::RoutineRelationReferenceFact> =
            Vec::new();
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
                for t in tl.targets() {
                    if t.star_token().is_some() {
                        has_unqualified_star = true;
                    }
                    if let Some(as_name) = t.as_name()
                        && let Some(tok) = as_name.name().and_then(|n| n.syntax().first_token())
                    {
                        target_aliases.insert(Self::resolve_identifier_token(tok.text()));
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
                if let Some(rel_fact) = Self::resolve_field_expr_reference(&field, syntax)
                    && !relations.contains(&rel_fact)
                {
                    relations.push(rel_fact);
                }
            }
            let enclosing_bindings =
                Self::collect_enclosing_select_bindings(select.syntax(), syntax);
            if let Some(rel_qname) = single_binding
                && !(rel_qname.schema.is_none() && cte_names.contains(&rel_qname.name.resolve()))
            {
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
                    if (!in_select_or_where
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
                    let local_shadow_key = match &rel_qname.schema {
                        Some(s) => format!("{}.{}", s.resolve(), rel_qname.name.resolve()),
                        None => rel_qname.name.resolve(),
                    };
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
                                column: Some(format!("\0?^{local_shadow_key}|{enc_mapped}")),
                            };
                        if !relations.contains(&enc_fact) {
                            relations.push(enc_fact);
                        }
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
                    if (!in_select_or_where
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
                    let local_shadows: Vec<String> = scope
                        .bindings
                        .iter()
                        .filter_map(|b| b.relation.as_ref())
                        .filter(|rq| {
                            !(rq.schema.is_none() && cte_names.contains(&rq.name.resolve()))
                        })
                        .map(|rq| match &rq.schema {
                            Some(s) => format!("{}.{}", s.resolve(), rq.name.resolve()),
                            None => rq.name.resolve(),
                        })
                        .collect();
                    let shadow_prefix = local_shadows.join(";");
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
                        let col_spec = if shadow_prefix.is_empty() {
                            format!("\0?*{enc_mapped}")
                        } else {
                            format!("\0?^{shadow_prefix}|{enc_mapped}")
                        };
                        let enc_fact =
                            crate::_internal::analysis::facts::RoutineRelationReferenceFact {
                                relation: enc_qname.clone(),
                                column: Some(col_spec),
                            };
                        if !relations.contains(&enc_fact) {
                            relations.push(enc_fact);
                        }
                    }
                }
            }
        }
        relations
    }

    /// Collect relation names referenced by a view body, skipping CTE
    /// declarations, keywords, and path segments used only inside expressions.
    pub(super) fn extract_view_dependencies(
        syntax: &squawk_syntax::SyntaxNode,
    ) -> Vec<QualifiedName> {
        let mut depends_on = Vec::new();
        let keywords = [
            "SELECT",
            "FROM",
            "WHERE",
            "JOIN",
            "ON",
            "AND",
            "OR",
            "AS",
            "WITH",
            "GROUP",
            "BY",
            "HAVING",
            "LIMIT",
            "OFFSET",
            "ORDER",
            "ASC",
            "DESC",
            "IN",
            "NOT",
            "IS",
            "NULL",
            "UNION",
            "ALL",
            "EXCEPT",
            "INTERSECT",
            "TRUE",
            "FALSE",
        ];

        for n in syntax.descendants().filter_map(PathSegmentRef::cast) {
            let text = n.text().to_string();
            let upper = text.to_uppercase();
            let is_quoted = n.is_quoted();
            let clean_text = Self::resolve_identifier_token(&text);

            if !is_quoted && keywords.contains(&upper.as_str()) {
                continue;
            }

            if n.syntax().ancestors().any(|a| CteName::can_cast(a.kind())) {
                continue;
            }

            let Some(relation) = n
                .syntax()
                .ancestors()
                .skip(1)
                .find_map(RelationNameRef::cast)
            else {
                continue;
            };

            let qname_candidate = relation
                .path_ref()
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr));
            if qname_candidate
                .as_ref()
                .is_none_or(|qn| qn.schema.is_none())
                && Self::visible_cte_names_at(relation.syntax()).contains(&clean_text)
            {
                continue;
            }

            let qname = if let Some(pr) = relation.path_ref() {
                if let Some(qn) = Self::path_ref_to_qualified_name(&pr) {
                    qn
                } else {
                    QualifiedName::new(None, Ident::new(clean_text.clone(), is_quoted))
                }
            } else {
                QualifiedName::new(None, Ident::new(clean_text.clone(), is_quoted))
            };

            if !depends_on.contains(&qname) {
                depends_on.push(qname);
            }
        }
        depends_on
    }
}
