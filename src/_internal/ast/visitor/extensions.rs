//! AST extraction for extensions, casts, extended statistics, `ANALYZE`, aggregates, and generic `ROUTINE` DDL.
//!
//! Converts `CREATE/ALTER/DROP EXTENSION`, `CAST`, `STATISTICS`, `AGGREGATE`, `ALTER/DROP ROUTINE`,
//! and `ANALYZE` syntax nodes into typed [`StatementFact`] values.

use super::*;

impl AstVisitor {
    /// Extracts a `CREATE EXTENSION` statement, including its target schema, version, and `CASCADE` flag.
    pub(super) fn extract_create_extension(node: &ast::CreateExtension) -> Option<StatementFact> {
        let name = Self::extension_name(node.extension()?.ident_token()?)?;
        let mut schema = None;
        let mut version = None;
        let mut cascade = false;
        for option in node.options() {
            match option {
                ast::CreateExtensionOption::ExtensionSchema(ext_schema) => {
                    schema = ext_schema
                        .schema_ref()
                        .map(|schema| Self::resolve_schema_ref(&schema));
                }
                ast::CreateExtensionOption::ExtensionVersionClause(ext_version) => {
                    version = Self::extension_version(Some(ext_version));
                }
                ast::CreateExtensionOption::ExtensionCascade(_) => {
                    cascade = true;
                }
            }
        }
        Some(StatementFact::CreateExtension(
            crate::_internal::analysis::facts::CreateExtensionFact {
                name,
                if_not_exists: node.if_not_exists().is_some(),
                schema,
                version,
                cascade,
            },
        ))
    }

    /// Extracts an `ALTER EXTENSION` statement (`ADD`/`DROP` member object, `UPDATE`, or `SET SCHEMA`).
    pub(super) fn extract_alter_extension(node: &ast::AlterExtension) -> Option<StatementFact> {
        let name = Self::extension_name(node.extension_ref()?.ident_token()?)?;
        let action = match node.action()? {
            ast::AlterExtensionAction::AlterExtensionAdd(add) => {
                crate::_internal::analysis::facts::AlterExtensionActionFact::Add(
                    Self::extension_member_fact(add.extension_member_object()?)?,
                )
            }
            ast::AlterExtensionAction::AlterExtensionDrop(drop) => {
                crate::_internal::analysis::facts::AlterExtensionActionFact::Drop(
                    Self::extension_member_fact(drop.extension_member_object()?)?,
                )
            }
            ast::AlterExtensionAction::AlterExtensionUpdate(update) => {
                crate::_internal::analysis::facts::AlterExtensionActionFact::Update {
                    version: Self::update_to_version(update.update_to()),
                }
            }
            ast::AlterExtensionAction::SetSchema(set_schema) => {
                crate::_internal::analysis::facts::AlterExtensionActionFact::SetSchema {
                    new_schema: Self::resolve_schema_ref(&set_schema.schema_ref()?),
                }
            }
        };
        Some(StatementFact::AlterExtension(
            crate::_internal::analysis::facts::AlterExtensionFact { name, action },
        ))
    }

    /// Extracts a `DROP EXTENSION` statement.
    pub(super) fn extract_drop_extension(node: &ast::DropExtension) -> Option<StatementFact> {
        let names = node
            .extension_refs()
            .filter_map(|extension| Self::extension_name(extension.ident_token()?))
            .collect::<Vec<_>>();
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropExtension(
            crate::_internal::analysis::facts::DropExtensionFact {
                names,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    fn extension_name(token: squawk_syntax::SyntaxToken) -> Option<String> {
        let text = token.text();
        if text.is_empty() {
            return None;
        }
        Some(Self::identifier_from_token(text).resolve())
    }

    fn extension_version(clause: Option<ast::ExtensionVersionClause>) -> Option<String> {
        let clause = clause?;
        clause
            .literal()
            .and_then(|literal| Self::resolve_string_literal(&literal))
            .or_else(|| {
                clause
                    .extension_version()
                    .and_then(|version| version.ident_token())
                    .map(|token| Self::identifier_from_token(token.text()).resolve())
            })
    }

    fn update_to_version(clause: Option<ast::UpdateTo>) -> Option<String> {
        let clause = clause?;
        clause
            .literal()
            .and_then(|literal| Self::resolve_string_literal(&literal))
            .or_else(|| {
                clause
                    .extension_version()
                    .and_then(|version| version.ident_token())
                    .map(|token| Self::identifier_from_token(token.text()).resolve())
            })
    }

    /// Converts an `ALTER EXTENSION ... ADD/DROP <object>` target into an `ExtensionMemberFact`.
    fn extension_member_fact(
        object: ast::ExtensionMemberObject,
    ) -> Option<crate::_internal::analysis::facts::ExtensionMemberFact> {
        use crate::_internal::analysis::facts::ExtensionMemberFact;
        use crate::_internal::model::extension::ExtensionMemberKind;
        Some(match object {
            ast::ExtensionMemberObject::ObjectTable(table) => Self::named_extension_member(
                ExtensionMemberKind::Relation,
                table
                    .table_name_ref()
                    .and_then(|name| name.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
            ),
            ast::ExtensionMemberObject::ObjectView(view) => Self::named_extension_member(
                ExtensionMemberKind::Relation,
                view.view_ref()
                    .and_then(|view| view.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
            ),
            ast::ExtensionMemberObject::ObjectMaterializedView(view) => {
                Self::named_extension_member(
                    ExtensionMemberKind::Relation,
                    view.view_ref()
                        .and_then(|view| view.path_ref())
                        .and_then(|path| Self::path_ref_to_qualified_name(&path)),
                )
            }
            ast::ExtensionMemberObject::ObjectSequence(sequence) => Self::named_extension_member(
                ExtensionMemberKind::Sequence,
                sequence
                    .sequence_ref()
                    .and_then(|sequence| sequence.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
            ),
            ast::ExtensionMemberObject::ObjectIndex(index) => Self::named_extension_member(
                ExtensionMemberKind::Index,
                index
                    .index_ref()
                    .and_then(|index| index.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
            ),
            ast::ExtensionMemberObject::ObjectType(ty) => Self::named_extension_member(
                ExtensionMemberKind::Type,
                ty.ty().and_then(|ty| match ty {
                    ast::Type::PathType(path_type) => path_type
                        .path_ref()
                        .and_then(|path| Self::path_ref_to_qualified_name(&path)),
                    _ => None,
                }),
            ),
            ast::ExtensionMemberObject::ObjectDomain(domain) => Self::named_extension_member(
                ExtensionMemberKind::Type,
                domain.ty().and_then(|ty| match ty {
                    ast::Type::PathType(path_type) => path_type
                        .path_ref()
                        .and_then(|path| Self::path_ref_to_qualified_name(&path)),
                    _ => None,
                }),
            ),
            ast::ExtensionMemberObject::ObjectSchema(schema) => {
                ExtensionMemberFact::Schema(Self::resolve_schema_ref(&schema.schema_ref()?))
            }
            ast::ExtensionMemberObject::ObjectCollation(collation) => Self::named_extension_member(
                ExtensionMemberKind::Collation,
                collation
                    .collation_ref()
                    .and_then(|collation| collation.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
            ),
            ast::ExtensionMemberObject::ObjectFunction(function) => {
                let signature = function.function_sig()?;
                ExtensionMemberFact::Routine {
                    name: Self::path_ref_to_qualified_name(
                        &signature.function_name_ref()?.path_ref()?,
                    )?,
                    params: Self::extract_signature_params(signature.param_list()),
                }
            }
            ast::ExtensionMemberObject::ObjectProcedure(procedure) => {
                let signature = procedure.procedure_sig()?;
                ExtensionMemberFact::Routine {
                    name: Self::path_ref_to_qualified_name(
                        &signature.procedure_name_ref()?.path_ref()?,
                    )?,
                    params: Self::extract_signature_params(signature.param_list()),
                }
            }
            ast::ExtensionMemberObject::ObjectRoutine(routine) => {
                let signature = routine.routine_sig()?;
                ExtensionMemberFact::Routine {
                    name: Self::path_ref_to_qualified_name(
                        &signature.routine_name_ref()?.path_ref()?,
                    )?,
                    params: Self::extract_signature_params(signature.param_list()),
                }
            }
            ast::ExtensionMemberObject::ObjectAggregate(aggregate) => {
                let aggregate = aggregate.aggregate()?;
                ExtensionMemberFact::Routine {
                    name: Self::path_ref_to_qualified_name(&aggregate.path_ref()?)?,
                    params: Self::extract_signature_params(aggregate.param_list()),
                }
            }
            ast::ExtensionMemberObject::ObjectCast(_) => {
                ExtensionMemberFact::Unmodeled("cast".to_string())
            }
            _ => ExtensionMemberFact::Unmodeled("extension_member".to_string()),
        })
    }

    fn named_extension_member(
        kind: crate::_internal::model::extension::ExtensionMemberKind,
        name: Option<QualifiedName>,
    ) -> crate::_internal::analysis::facts::ExtensionMemberFact {
        match name {
            Some(name) => {
                crate::_internal::analysis::facts::ExtensionMemberFact::Named { kind, name }
            }
            None => crate::_internal::analysis::facts::ExtensionMemberFact::Unmodeled(
                "extension_member".to_string(),
            ),
        }
    }

    fn extract_cast_sig_types(sig: &ast::CastSig) -> Option<(String, String)> {
        let mut types = sig.syntax().children().filter_map(ast::Type::cast);
        let source = types.next()?.syntax().text().to_string();
        let target = types.next()?.syntax().text().to_string();
        Some((source, target))
    }

    /// Extracts a `CREATE CAST` statement (source/target types, cast method, and cast context).
    pub(super) fn extract_create_cast(node: &ast::CreateCast) -> Option<StatementFact> {
        let (source_type, target_type) = Self::extract_cast_sig_types(&node.cast_sig()?)?;
        let method = match node.cast_method()? {
            ast::CastMethod::WithoutFunction(_) => {
                crate::_internal::analysis::facts::CastMethodFact::WithoutFunction
            }
            ast::CastMethod::WithInout(_) => {
                crate::_internal::analysis::facts::CastMethodFact::WithInout
            }
            ast::CastMethod::WithFunction(wf) => {
                let sig = wf.function_sig()?;
                let path = sig.function_name_ref()?.path_ref()?;
                let name = Self::path_ref_to_qualified_name(&path)?;
                let has_param_list = sig.param_list().is_some();
                let params = Self::extract_signature_params(sig.param_list());
                crate::_internal::analysis::facts::CastMethodFact::WithFunction {
                    sig: crate::_internal::analysis::facts::FunctionSigFact { name, params },
                    has_param_list,
                }
            }
        };
        let context = match node.cast_context() {
            Some(ast::CastContext::AsImplicit(_)) => {
                crate::_internal::analysis::facts::CastContextFact::Implicit
            }
            Some(ast::CastContext::AsAssignment(_)) => {
                crate::_internal::analysis::facts::CastContextFact::Assignment
            }
            None => crate::_internal::analysis::facts::CastContextFact::Explicit,
        };
        Some(StatementFact::CreateCast(
            crate::_internal::analysis::facts::CreateCastFact {
                source_type,
                target_type,
                method,
                context,
            },
        ))
    }

    /// Extracts a `DROP CAST` statement.
    pub(super) fn extract_drop_cast(node: &ast::DropCast) -> Option<StatementFact> {
        let (source_type, target_type) = Self::extract_cast_sig_types(&node.cast_sig()?)?;
        Some(StatementFact::DropCast(
            crate::_internal::analysis::facts::DropCastFact {
                source_type,
                target_type,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    /// Extracts a `CREATE STATISTICS` statement, separating simple column references from expressions
    /// and collecting any routines or cast types used in statistics expressions.
    pub(super) fn extract_create_statistics(node: &ast::CreateStatistics) -> Option<StatementFact> {
        let name = node
            .statistics()
            .and_then(|s| s.path())
            .and_then(|p| Self::path_to_qualified_name(&p));
        let if_not_exists = node.if_not_exists().is_some();
        let kinds = node
            .stat_types()
            .map(|st| {
                st.statistics_kinds()
                    .filter_map(|k| {
                        k.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let on_clause = node.statistics_on_clause()?;
        let mut columns = Vec::new();
        let mut name_elements = Vec::new();
        let mut expression_columns = Vec::new();
        let mut expr_texts = Vec::new();
        let mut expression_result_types = Vec::new();
        for expr in on_clause.exprs() {
            let mut unwrapped = expr.clone();
            while let ast::Expr::ParenExpr(pe) = &unwrapped {
                if let Some(inner) = pe.expr() {
                    unwrapped = inner;
                } else {
                    break;
                }
            }
            match &unwrapped {
                ast::Expr::NameRef(nr) => {
                    let col = Self::resolve_name_ref(nr);
                    columns.push(col.clone());
                    name_elements.push(col);
                }
                _ => {
                    name_elements.push("expr".to_string());
                    if let ast::Expr::CastExpr(ce) = &unwrapped
                        && let Some(ty) = ce.ty()
                        && let Some(reference) = Self::qualified_name_from_type(&ty)
                        && !expression_result_types.contains(&reference)
                    {
                        expression_result_types.push(reference);
                    }
                    expr_texts.push(unwrapped.syntax().text().to_string().trim().to_string());
                }
            }
        }
        let expression_count = expr_texts.len();
        let expressions_sql = (!expr_texts.is_empty()).then(|| expr_texts.join(", "));
        let table_path = node.from_table()?.table_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&table_path)?;
        let table_bare = table.name.resolve();
        if let Some(ref raw_exprs) = expressions_sql
            && let Some(irs) = crate::_internal::analysis::expr_visitor::ExprVisitor::parse_expression_list_preserving_partials(raw_exprs)
        {
            for ir in &irs {
                for col in ir.known_referenced_columns_for_table(Some(&table_bare)) {
                    if !expression_columns.contains(&col) {
                        expression_columns.push(col);
                    }
                }
            }
        }
        let expression_routines = Self::extract_view_routines(on_clause.syntax());
        let expression_types = Self::extract_view_cast_types(on_clause.syntax());
        Some(StatementFact::CreateStatistics(
            crate::_internal::analysis::facts::CreateStatisticsFact {
                name,
                if_not_exists,
                kinds,
                columns,
                name_elements,
                expression_columns,
                expressions: expr_texts,
                expression_count,
                expressions_sql,
                expression_routines,
                expression_types,
                expression_result_types,
                table,
            },
        ))
    }

    pub(super) fn parse_sql_numeric_f64(raw: &str) -> Option<f64> {
        if let Some(i) = Self::parse_postgres_i32_literal(raw) {
            return Some(i as f64);
        }
        let cleaned: String = raw
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '_')
            .collect();
        cleaned.parse::<f64>().ok()
    }

    /// Parses a PostgreSQL 32-bit integer literal, supporting decimal, `0x` hex, `0o` octal,
    /// `0b` binary, and single underscore digit separators.
    fn parse_postgres_i32_literal(raw: &str) -> Option<i32> {
        let s = raw.trim();
        let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
            (-1i64, r.trim())
        } else if let Some(r) = s.strip_prefix('+') {
            (1i64, r.trim())
        } else {
            (1i64, s)
        };
        let valid_underscores = |slice: &str| -> bool {
            !slice.starts_with('_') && !slice.ends_with('_') && !slice.contains("__")
        };
        let valid_radix_underscores = |slice: &str| -> bool {
            let s = slice.strip_prefix('_').unwrap_or(slice);
            !s.is_empty() && valid_underscores(s)
        };
        let mag = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            if !valid_radix_underscores(hex) {
                return None;
            }
            i64::from_str_radix(&hex.replace('_', ""), 16).ok()?
        } else if let Some(oct) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
            if !valid_radix_underscores(oct) {
                return None;
            }
            i64::from_str_radix(&oct.replace('_', ""), 8).ok()?
        } else if let Some(bin) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
            if !valid_radix_underscores(bin) {
                return None;
            }
            i64::from_str_radix(&bin.replace('_', ""), 2).ok()?
        } else {
            if rest.is_empty() || !valid_underscores(rest) {
                return None;
            }
            rest.replace('_', "").parse::<i64>().ok()?
        };
        i32::try_from(sign.checked_mul(mag)?).ok()
    }

    /// Extracts an `ALTER STATISTICS` statement (`RENAME TO`, `OWNER TO`, `SET SCHEMA`, or `SET STATISTICS`).
    pub(super) fn extract_alter_statistics(node: &ast::AlterStatistics) -> Option<StatementFact> {
        let path = node.statistics_ref()?.path_ref()?;
        let name = Self::path_ref_to_qualified_name(&path)?;
        let action = match node.action()? {
            ast::AlterStatisticsAction::StatisticsRenameTo(rt) => {
                let seg = rt.statistics()?.path()?.segment()?;
                crate::_internal::analysis::facts::AlterStatisticsActionFact::RenameTo(
                    Self::resolve_name(seg),
                )
            }
            ast::AlterStatisticsAction::OwnerTo(ot) => {
                crate::_internal::analysis::facts::AlterStatisticsActionFact::OwnerTo(
                    Self::extract_role(&ot.role_ref()?),
                )
            }
            ast::AlterStatisticsAction::SetSchema(ss) => {
                crate::_internal::analysis::facts::AlterStatisticsActionFact::SetSchema(
                    Self::resolve_ast_identifier(&ss.schema_ref()?),
                )
            }
            ast::AlterStatisticsAction::SetStatistics(ss) => {
                let target = if ss.default_token().is_some() {
                    crate::_internal::analysis::facts::StatisticsTarget::Default
                } else {
                    let compact: String = ss
                        .expr()?
                        .syntax()
                        .descendants_with_tokens()
                        .filter_map(|el| el.into_token())
                        .filter(|tok| !tok.kind().is_trivia())
                        .map(|tok| tok.text().to_string())
                        .collect();
                    let val = Self::parse_postgres_i32_literal(&compact)?;
                    crate::_internal::analysis::facts::StatisticsTarget::Value(val)
                };
                crate::_internal::analysis::facts::AlterStatisticsActionFact::SetStatistics(target)
            }
        };
        let if_exists = node
            .syntax()
            .descendants_with_tokens()
            .filter_map(|e| e.into_token())
            .any(|t| t.kind() == squawk_syntax::SyntaxKind::COMMENT && t.text() == "/*\x1fE*/");
        Some(StatementFact::AlterStatistics(
            crate::_internal::analysis::facts::AlterStatisticsFact {
                name,
                if_exists,
                action,
            },
        ))
    }

    /// Extracts a `DROP STATISTICS` statement.
    pub(super) fn extract_drop_statistics(node: &ast::DropStatistics) -> Option<StatementFact> {
        let names: Vec<QualifiedName> = node
            .statistics_refs()
            .filter_map(|r| r.path_ref())
            .filter_map(|p| Self::path_ref_to_qualified_name(&p))
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropStatistics(
            crate::_internal::analysis::facts::DropStatisticsFact {
                names,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    /// Extracts an `ANALYZE` statement, its options, and its target tables and columns.
    pub(super) fn extract_analyze(node: &ast::Analyze) -> Option<StatementFact> {
        let mut options = Vec::new();
        if node.verbose_token().is_some() {
            options.push(crate::_internal::analysis::facts::AttributeFact {
                name: "verbose".to_string(),
                value: None,
                namespace: None,
            });
        }
        if let Some(opt_list) = node.option_item_list() {
            for item in opt_list.option_items() {
                let Some(key) = item
                    .option_item_key()
                    .and_then(|k| k.syntax().first_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                else {
                    continue;
                };
                let value = item.option_item_value().map(|v| {
                    if let Some(expr) = v.expr() {
                        if let ast::Expr::Literal(lit) = &expr
                            && let Some(s) = Self::resolve_string_literal(lit)
                        {
                            return format!("'{s}'");
                        }
                        expr.syntax().text().to_string().trim().to_string()
                    } else if let Some(vn) = v.option_item_value_name() {
                        vn.syntax().text().to_string().trim().to_string()
                    } else {
                        v.syntax().text().to_string().trim().to_string()
                    }
                });
                options.push(crate::_internal::analysis::facts::AttributeFact {
                    name: key,
                    value,
                    namespace: None,
                });
            }
        }
        let mut targets = Vec::new();
        if let Some(list) = node.table_and_columns_list() {
            for tc in list.table_and_columnss() {
                let trn = tc.table_relation_name()?;
                let only = trn.only_token().is_some();
                let path = trn.table_name_ref()?.path_ref()?;
                let relation = Self::path_ref_to_qualified_name(&path)?;
                let columns = tc
                    .column_ref_list()
                    .map(|cl| {
                        cl.column_name_refs()
                            .filter_map(|c| {
                                c.syntax()
                                    .first_token()
                                    .map(|t| Self::resolve_identifier_token(t.text()))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                targets.push(crate::_internal::analysis::facts::AnalyzeTargetFact {
                    relation,
                    columns,
                    only,
                });
            }
        }
        Some(StatementFact::Analyze(
            crate::_internal::analysis::facts::AnalyzeFact { options, targets },
        ))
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

    /// Extracts an `ALTER AGGREGATE` statement (`RENAME TO`, `OWNER TO`, or `SET SCHEMA`).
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

    /// Extracts a `DROP AGGREGATE` statement.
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

    /// Extracts an `ALTER ROUTINE` statement, which can target an aggregate, function, or procedure.
    pub(super) fn extract_alter_routine(node: &ast::AlterRoutine) -> Option<StatementFact> {
        let sig = node.routine_sig()?;
        let path = sig.routine_name_ref()?.path_ref()?;
        let name = Self::path_ref_to_qualified_name(&path)?;
        let params = Self::extract_procedure_signature_params(sig.param_list());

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

    /// Extracts a `DROP ROUTINE` statement.
    pub(super) fn extract_drop_routine(node: &ast::DropRoutine) -> Option<StatementFact> {
        let signatures = node
            .routine_sig_list()
            .map(|sl| {
                sl.routine_sigs()
                    .filter_map(|sig| {
                        let path = sig.routine_name_ref()?.path_ref()?;
                        Some(crate::_internal::analysis::facts::FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path)?,
                            params: Self::extract_procedure_signature_params(sig.param_list()),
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
