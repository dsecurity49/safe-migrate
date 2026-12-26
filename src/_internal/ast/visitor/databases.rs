//! AST extraction for database-level DDL (`CREATE/ALTER/DROP DATABASE`).

use super::*;

impl AstVisitor {
    /// Extracts a single `CREATE/ALTER DATABASE` option (`OWNER`, `TEMPLATE`, `ENCODING`,
    /// `TABLESPACE`, `CONNECTION LIMIT`, or generic named option).
    pub(super) fn extract_db_option(
        opt: squawk_syntax::ast::DatabaseOption,
    ) -> crate::_internal::analysis::facts::DatabaseOptionFact {
        let value_for = |default: bool, expr: Option<ast::Expr>, fallback: Option<String>| {
            if default {
                crate::_internal::analysis::facts::DatabaseOptionValue::Default
            } else {
                let extracted = expr
                    .and_then(|expr| match expr {
                        ast::Expr::Literal(literal) if literal.is_string() => {
                            literal.decoded_value().map(|text| text.into_text())
                        }
                        other => Some(other.syntax().text().to_string()),
                    })
                    .or(fallback);
                crate::_internal::analysis::facts::DatabaseOptionValue::Literal(extracted)
            }
        };

        match opt {
            ast::DatabaseOption::DatabaseOptionOwner(opt) => {
                let fallback = opt
                    .role_ref()
                    .map(|role| Self::resolve_ast_identifier(&role));
                crate::_internal::analysis::facts::DatabaseOptionFact::Owner(value_for(
                    opt.default_token().is_some(),
                    opt.expr(),
                    fallback,
                ))
            }
            ast::DatabaseOption::DatabaseOptionTemplate(opt) => {
                let fallback = opt
                    .database_ref()
                    .map(|db| Self::resolve_ast_identifier(&db));
                crate::_internal::analysis::facts::DatabaseOptionFact::Template(value_for(
                    opt.default_token().is_some(),
                    opt.expr(),
                    fallback,
                ))
            }
            ast::DatabaseOption::DatabaseOptionEncoding(opt) => {
                let fallback = opt
                    .config_value_name()
                    .map(|v| Self::resolve_ast_identifier(&v));
                crate::_internal::analysis::facts::DatabaseOptionFact::Encoding(value_for(
                    opt.default_token().is_some(),
                    opt.expr(),
                    fallback,
                ))
            }
            ast::DatabaseOption::DatabaseOptionTablespace(opt) => {
                let fallback = opt
                    .tablespace_ref()
                    .map(|ts| Self::resolve_ast_identifier(&ts));
                crate::_internal::analysis::facts::DatabaseOptionFact::Tablespace(value_for(
                    opt.default_token().is_some(),
                    opt.expr(),
                    fallback,
                ))
            }
            ast::DatabaseOption::DatabaseOptionConnectionLimit(opt) => {
                let fallback = opt
                    .config_value_name()
                    .map(|v| Self::resolve_ast_identifier(&v));
                crate::_internal::analysis::facts::DatabaseOptionFact::ConnectionLimit(value_for(
                    opt.default_token().is_some(),
                    opt.expr(),
                    fallback,
                ))
            }
            ast::DatabaseOption::DatabaseOptionLocation(opt) => {
                let fallback = opt
                    .config_value_name()
                    .map(|v| Self::resolve_ast_identifier(&v));
                let value = value_for(opt.default_token().is_some(), opt.expr(), fallback);
                crate::_internal::analysis::facts::DatabaseOptionFact::Named(
                    "location".to_string(),
                    value,
                )
            }
            ast::DatabaseOption::DatabaseOptionGeneric(opt) => {
                let fallback = opt
                    .config_value_name()
                    .map(|v| Self::resolve_ast_identifier(&v));
                let value = value_for(opt.default_token().is_some(), opt.expr(), fallback);
                opt.ident_token()
                    .map(|ident| {
                        crate::_internal::analysis::facts::DatabaseOptionFact::Named(
                            ident.text().to_string(),
                            value.clone(),
                        )
                    })
                    .unwrap_or(
                        crate::_internal::analysis::facts::DatabaseOptionFact::Unknown(value),
                    )
            }
        }
    }

    /// Extracts a `CREATE DATABASE` statement.
    pub(super) fn extract_create_database(node: &CreateDatabase) -> Option<StatementFact> {
        let name = node
            .database()
            .and_then(|d| d.ident_token())
            .map(|t| Self::resolve_identifier_token(t.text()))
            .unwrap_or_default();
        let options = node
            .database_option_list()
            .map(|ol| ol.database_options().map(Self::extract_db_option).collect())
            .unwrap_or_default();
        Some(StatementFact::CreateDatabase(
            crate::_internal::analysis::facts::CreateDatabaseFact { name, options },
        ))
    }

    /// Extracts an `ALTER DATABASE` statement.
    pub(super) fn extract_alter_database(node: &ast::AlterDatabase) -> Option<StatementFact> {
        use squawk_syntax::ast::AlterDatabaseAction;
        let name = node
            .database_ref()
            .and_then(|dr| dr.ident_token())
            .map(|t| Self::identifier_from_token(t.text()))
            .unwrap_or_else(|| Ident::new(String::new(), false));
        let name = QualifiedName::new(None, name);

        let action = match node.action()? {
            AlterDatabaseAction::DatabaseRenameTo(rt) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::Rename {
                    to: rt
                        .database()
                        .and_then(|d| d.ident_token())
                        .map(|t| Self::resolve_identifier_token(t.text()))
                        .unwrap_or_default(),
                }
            }
            AlterDatabaseAction::OwnerTo(ot) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::OwnerChange(
                    Self::extract_role(&ot.role_ref()?),
                )
            }
            AlterDatabaseAction::SetTablespace(st) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::TablespaceChange {
                    new_tablespace: st
                        .tablespace_ref()
                        .and_then(|tr| tr.ident_token())
                        .map(|t| Self::resolve_identifier_token(t.text()))
                        .unwrap_or_default(),
                }
            }
            AlterDatabaseAction::SetConfigParam(scp) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::SetConfigParam {
                    param: scp
                        .config_parameter_ref()
                        .and_then(|cpr| cpr.path_ref())
                        .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                        .map(|qn| match qn.schema {
                            Some(schema) => format!("{}.{}", schema.resolve(), qn.name.resolve()),
                            None => qn.name.resolve(),
                        })
                        .unwrap_or_default(),
                }
            }
            AlterDatabaseAction::ResetConfigParam(rcp) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::ResetConfigParam {
                    param: rcp.reset_target().and_then(Self::extract_reset_target_name),
                }
            }
            AlterDatabaseAction::RefreshCollationVersion(_) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::RefreshCollationVersion
            }
            AlterDatabaseAction::DatabaseOptionList(ol) => {
                crate::_internal::analysis::facts::AlterDatabaseAction::OptionChanges(
                    ol.database_options().map(Self::extract_db_option).collect(),
                )
            }
        };

        Some(StatementFact::AlterDatabase(
            crate::_internal::analysis::facts::AlterDatabaseFact { name, action },
        ))
    }

    /// Extracts a `DROP DATABASE` statement.
    pub(super) fn extract_drop_database(node: &ast::DropDatabase) -> Option<StatementFact> {
        let name = node
            .database_ref()
            .and_then(|dr| dr.ident_token())
            .map(|t| Self::identifier_from_token(t.text()))
            .unwrap_or_else(|| Ident::new(String::new(), false));
        let name = QualifiedName::new(None, name);
        Some(StatementFact::DropDatabase(
            crate::_internal::analysis::facts::DropDatabaseFact {
                name,
                if_exists: node.if_exists().is_some(),
            },
        ))
    }
}
