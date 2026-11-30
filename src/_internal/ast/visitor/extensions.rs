use super::*;

impl AstVisitor {
    pub(super) fn extract_create_extension(node: &ast::CreateExtension) -> Option<StatementFact> {
        let name = Self::extension_name(node.extension()?.ident_token()?)?;
        let schema = node
            .extension_schema()
            .and_then(|schema| schema.schema_ref())
            .map(|schema| Self::resolve_schema_ref(&schema));
        let version = Self::extension_version(node.extension_version_clause());
        Some(StatementFact::CreateExtension(
            crate::_internal::analysis::facts::CreateExtensionFact {
                name,
                if_not_exists: node.if_not_exists().is_some(),
                schema,
                version,
                cascade: node.cascade_token().is_some(),
            },
        ))
    }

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
                ty.type_name_ref()
                    .and_then(|name| name.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
            ),
            ast::ExtensionMemberObject::ObjectDomain(domain) => Self::named_extension_member(
                ExtensionMemberKind::Type,
                domain
                    .domain_ref()
                    .and_then(|domain| domain.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path)),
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
                    for col in crate::_internal::analysis::expr_visitor::ExprVisitor::convert(
                        unwrapped.clone(),
                    )
                    .known_referenced_columns()
                    {
                        if !expression_columns.contains(&col) {
                            expression_columns.push(col);
                        }
                    }
                    expr_texts.push(unwrapped.syntax().text().to_string().trim().to_string());
                }
            }
        }
        let expression_count = expr_texts.len();
        let expressions_sql = (!expr_texts.is_empty()).then(|| expr_texts.join(", "));
        let table_path = node.from_table()?.table_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&table_path)?;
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
        let mag = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            if hex.is_empty() || !valid_underscores(hex) {
                return None;
            }
            i64::from_str_radix(&hex.replace('_', ""), 16).ok()?
        } else if let Some(oct) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
            if oct.is_empty() || !valid_underscores(oct) {
                return None;
            }
            i64::from_str_radix(&oct.replace('_', ""), 8).ok()?
        } else if let Some(bin) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
            if bin.is_empty() || !valid_underscores(bin) {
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
}
