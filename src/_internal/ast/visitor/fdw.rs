//! AST extraction for PostgreSQL foreign-data wrapper DDL:
//! `FOREIGN DATA WRAPPER`, `SERVER`, `USER MAPPING`, `FOREIGN TABLE`, and `IMPORT FOREIGN SCHEMA`.

use super::*;
use crate::_internal::analysis::facts::{
    AlterForeignDataWrapperActionFact, AlterForeignDataWrapperFact, AlterForeignTableFact,
    AlterServerActionFact, AlterServerFact, AlterUserMappingFact, CreateForeignDataWrapperFact,
    CreateForeignTableFact, CreateServerFact, CreateUserMappingFact, DropForeignDataWrapperFact,
    DropForeignTableFact, DropServerFact, DropUserMappingFact, ImportForeignSchemaFact, RoleFact,
    UserMappingRoleFact,
};

impl AstVisitor {
    fn extract_fdw_handler_validator(
        list: &ast::FdwOptionList,
    ) -> (Option<Option<QualifiedName>>, Option<Option<QualifiedName>>) {
        let mut handler: Option<Option<QualifiedName>> = None;
        let mut validator: Option<Option<QualifiedName>> = None;
        for opt in list.fdw_options() {
            match opt {
                ast::FdwOption::OptionHandler(h) => {
                    if let Some(qn) = h
                        .function_name_ref()
                        .and_then(|f| f.path_ref())
                        .and_then(|p| Self::path_ref_to_qualified_name(&p))
                    {
                        handler = Some(Some(qn));
                    }
                }
                ast::FdwOption::OptionNoHandler(_) => {
                    handler = Some(None);
                }
                ast::FdwOption::OptionValidator(v) => {
                    if let Some(qn) = v
                        .function_name_ref()
                        .and_then(|f| f.path_ref())
                        .and_then(|p| Self::path_ref_to_qualified_name(&p))
                    {
                        validator = Some(Some(qn));
                    }
                }
                ast::FdwOption::OptionNoValidator(_) => {
                    validator = Some(None);
                }
                ast::FdwOption::OptionAlterOptionList(_)
                | ast::FdwOption::OptionConnection(_)
                | ast::FdwOption::OptionNoConnection(_) => {}
            }
        }
        (handler, validator)
    }

    fn is_unquoted_public_role_ref(role_ref: &ast::RoleRef) -> bool {
        let trimmed = role_ref.syntax().text().to_string();
        let trimmed = trimmed.trim();
        !trimmed.starts_with('"') && trimmed.eq_ignore_ascii_case("public")
    }

    fn extract_user_mapping_role(node: &ast::UserMappingRole) -> Option<UserMappingRoleFact> {
        if node.user_token().is_some() {
            return Some(UserMappingRoleFact::Role(RoleFact::CurrentUser));
        }
        if let Some(role_ref) = node.role_ref() {
            if Self::is_unquoted_public_role_ref(&role_ref) {
                return Some(UserMappingRoleFact::Public);
            }
            let role = Self::extract_role(&role_ref);
            return Some(UserMappingRoleFact::Role(role));
        }
        if node
            .syntax()
            .children_with_tokens()
            .filter_map(|el| el.into_token())
            .any(|tok| !tok.kind().is_trivia() && tok.text().eq_ignore_ascii_case("public"))
        {
            return Some(UserMappingRoleFact::Public);
        }
        None
    }

    pub(super) fn extract_create_foreign_data_wrapper(
        node: &ast::CreateForeignDataWrapper,
    ) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.foreign_data_wrapper()?);
        let (handler, validator) = node
            .fdw_option_list()
            .map(|list| Self::extract_fdw_handler_validator(&list))
            .unwrap_or((None, None));
        Some(StatementFact::CreateForeignDataWrapper(
            CreateForeignDataWrapperFact {
                name,
                handler: handler.flatten(),
                validator: validator.flatten(),
            },
        ))
    }

    pub(super) fn extract_alter_foreign_data_wrapper(
        node: &ast::AlterForeignDataWrapper,
    ) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.foreign_data_wrapper_ref()?);
        let action = match node.action()? {
            ast::AlterForeignDataWrapperAction::FdwOptionList(list) => {
                let (handler, validator) = Self::extract_fdw_handler_validator(&list);
                AlterForeignDataWrapperActionFact::Options { handler, validator }
            }
            ast::AlterForeignDataWrapperAction::ForeignDataWrapperRenameTo(rename) => {
                let new_name = Self::resolve_ast_identifier(&rename.foreign_data_wrapper()?);
                AlterForeignDataWrapperActionFact::RenameTo(new_name)
            }
            ast::AlterForeignDataWrapperAction::OwnerTo(owner) => {
                let role = Self::extract_role(&owner.role_ref()?);
                AlterForeignDataWrapperActionFact::OwnerTo(role)
            }
        };
        Some(StatementFact::AlterForeignDataWrapper(
            AlterForeignDataWrapperFact { name, action },
        ))
    }

    pub(super) fn extract_drop_foreign_data_wrapper(
        node: &ast::DropForeignDataWrapper,
    ) -> Option<StatementFact> {
        let names: Vec<String> = node
            .foreign_data_wrapper_refs()
            .map(|r| Self::resolve_ast_identifier(&r))
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropForeignDataWrapper(
            DropForeignDataWrapperFact {
                names,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_create_server(node: &ast::CreateServer) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.server()?);
        let fdw_name = Self::resolve_ast_identifier(&node.foreign_data_wrapper_ref()?);
        let server_type = node
            .server_type()
            .and_then(|st| st.literal())
            .and_then(|lit| Self::resolve_string_literal(&lit));
        let server_version = node
            .server_version()
            .and_then(|sv| sv.literal())
            .and_then(|lit| Self::resolve_string_literal(&lit));
        Some(StatementFact::CreateServer(CreateServerFact {
            name,
            fdw_name,
            if_not_exists: node.if_not_exists().is_some(),
            server_type,
            server_version,
        }))
    }

    pub(super) fn extract_alter_server(node: &ast::AlterServer) -> Option<StatementFact> {
        let name = Self::resolve_ast_identifier(&node.server_ref()?);
        let mut actions = Vec::new();
        for action in node.actions() {
            match action {
                ast::AlterServerAction::ServerVersion(sv) => {
                    let version = sv
                        .literal()
                        .and_then(|lit| Self::resolve_string_literal(&lit));
                    actions.push(AlterServerActionFact::Version(version));
                }
                ast::AlterServerAction::AlterOptionList(_) => {
                    actions.push(AlterServerActionFact::Options);
                }
                ast::AlterServerAction::OwnerTo(owner) => {
                    let role = Self::extract_role(&owner.role_ref()?);
                    actions.push(AlterServerActionFact::OwnerTo(role));
                }
                ast::AlterServerAction::ServerRenameTo(rename) => {
                    let new_name = Self::resolve_ast_identifier(&rename.server()?);
                    actions.push(AlterServerActionFact::RenameTo(new_name));
                }
            }
        }
        if actions.is_empty() {
            return None;
        }
        Some(StatementFact::AlterServer(AlterServerFact {
            name,
            actions,
        }))
    }

    pub(super) fn extract_drop_server(node: &ast::DropServer) -> Option<StatementFact> {
        let names: Vec<String> = node
            .server_refs()
            .map(|r| Self::resolve_ast_identifier(&r))
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropServer(DropServerFact {
            names,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    pub(super) fn extract_create_user_mapping(
        node: &ast::CreateUserMapping,
    ) -> Option<StatementFact> {
        let role = Self::extract_user_mapping_role(&node.user_mapping_role()?)?;
        let server_name = Self::resolve_ast_identifier(&node.server_clause()?.server_ref()?);
        Some(StatementFact::CreateUserMapping(CreateUserMappingFact {
            role,
            server_name,
            if_not_exists: node.if_not_exists().is_some(),
        }))
    }

    pub(super) fn extract_alter_user_mapping(
        node: &ast::AlterUserMapping,
    ) -> Option<StatementFact> {
        let role = if let Some(role_ref) = node.role_ref() {
            if Self::is_unquoted_public_role_ref(&role_ref) {
                UserMappingRoleFact::Public
            } else {
                UserMappingRoleFact::Role(Self::extract_role(&role_ref))
            }
        } else if node.user_token().is_some() {
            UserMappingRoleFact::Role(RoleFact::CurrentUser)
        } else {
            // `ALTER USER MAPPING FOR PUBLIC SERVER ...`
            UserMappingRoleFact::Public
        };
        let server_name = Self::resolve_ast_identifier(&node.server_clause()?.server_ref()?);
        Some(StatementFact::AlterUserMapping(AlterUserMappingFact {
            role,
            server_name,
        }))
    }

    pub(super) fn extract_drop_user_mapping(node: &ast::DropUserMapping) -> Option<StatementFact> {
        let role = Self::extract_user_mapping_role(&node.user_mapping_role()?)?;
        let server_name = Self::resolve_ast_identifier(&node.server_clause()?.server_ref()?);
        Some(StatementFact::DropUserMapping(DropUserMappingFact {
            role,
            server_name,
            if_exists: node.if_exists().is_some(),
        }))
    }

    pub(super) fn extract_create_foreign_table(
        node: &ast::CreateForeignTable,
    ) -> Option<StatementFact> {
        let path = node.table_name()?.path()?;
        let name = Self::path_to_qualified_name(&path)?;
        let server_name = Self::resolve_ast_identifier(&node.server_clause()?.server_ref()?);

        let partition_of = node
            .partition_of()
            .and_then(|po| po.table_name_ref())
            .and_then(|t| t.path_ref())
            .and_then(|p| Self::path_ref_to_qualified_name(&p));
        let partition_bound = node
            .partition_type()
            .map(|pt| pt.syntax().text().to_string());
        let inherits = match node.inherits() {
            Some(inherits) => inherits
                .table_name_refs()
                .map(|table| {
                    table
                        .path_ref()
                        .and_then(|path| Self::path_ref_to_qualified_name(&path))
                })
                .collect::<Option<Vec<_>>>()?,
            None => Vec::new(),
        };
        let (columns, foreign_keys, table_constraints, like_sources) = match node.table_arg_list() {
            Some(args) => Self::extract_table_body(args.args())?,
            None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
        };

        Some(StatementFact::CreateForeignTable(CreateForeignTableFact {
            name,
            if_not_exists: node.if_not_exists().is_some(),
            server_name,
            columns,
            foreign_keys,
            table_constraints,
            like_sources,
            inherits,
            partition_of,
            partition_bound,
        }))
    }

    pub(super) fn extract_alter_foreign_table(
        node: &ast::AlterForeignTable,
    ) -> Option<StatementFact> {
        let table_rel = node.table_relation_name()?;
        let path = table_rel.table_name_ref()?.path_ref()?;
        let name = Self::path_ref_to_qualified_name(&path)?;
        let only = table_rel.only_token().is_some();
        let (mut actions, has_unsupported_action) =
            Self::extract_alter_table_actions(node.actions(), true)?;
        for child in node.syntax().children() {
            if let Some(ss) = SetSchema::cast(child)
                && !actions
                    .iter()
                    .any(|a| matches!(a, AlterTableActionFact::SetSchema { .. }))
                && let Some(schema_ref) = ss.schema_ref()
            {
                actions.push(AlterTableActionFact::SetSchema {
                    new_schema: Self::resolve_schema_ref(&schema_ref),
                });
            }
        }
        Some(StatementFact::AlterForeignTable(AlterForeignTableFact {
            name,
            if_exists: node.if_exists().is_some(),
            only,
            actions,
            has_unsupported_action,
        }))
    }

    pub(super) fn extract_drop_foreign_table(
        node: &ast::DropForeignTable,
    ) -> Option<StatementFact> {
        let names = node
            .table_name_refs()
            .map(|t| {
                t.path_ref()
                    .and_then(|p| Self::path_ref_to_qualified_name(&p))
            })
            .collect::<Option<Vec<_>>>()?;
        if names.is_empty() {
            return None;
        }
        Some(StatementFact::DropForeignTable(DropForeignTableFact {
            names,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        }))
    }

    pub(super) fn extract_import_foreign_schema(
        node: &ast::ImportForeignSchema,
    ) -> Option<StatementFact> {
        let remote_schema = Self::resolve_ast_identifier(&node.schema_ref()?);
        let server_name = Self::resolve_ast_identifier(&node.server_clause()?.server_ref()?);
        let local_schema = Self::resolve_ast_identifier(&node.into_schema()?.schema_ref()?);
        let (limit_to, except) = match node.import_table_filter() {
            Some(ast::ImportTableFilter::LimitToTables(lt)) => (
                Some(
                    lt.remote_table_name_refs()
                        .map(|r| Self::resolve_ast_identifier(&r))
                        .collect(),
                ),
                None,
            ),
            Some(ast::ImportTableFilter::ExceptTables(ex)) => (
                None,
                Some(
                    ex.remote_table_name_refs()
                        .map(|r| Self::resolve_ast_identifier(&r))
                        .collect(),
                ),
            ),
            None => (None, None),
        };
        Some(StatementFact::ImportForeignSchema(
            ImportForeignSchemaFact {
                remote_schema,
                server_name,
                local_schema,
                limit_to,
                except,
            },
        ))
    }
}
