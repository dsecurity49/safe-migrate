//! AST extraction for role, user, and group DDL (`CREATE/ALTER/DROP ROLE`, `USER`, `GROUP`)
//! and shared privilege/target helpers used by `GRANT` and `REVOKE`.

use super::*;

#[derive(Default)]
/// Normalized role attributes parsed from a `CREATE` or `ALTER` role option list.
struct ExtractedRoleOptions {
    inherits: Option<bool>,
    can_login: Option<bool>,
    is_superuser: Option<bool>,
    can_create_db: Option<bool>,
    can_create_role: Option<bool>,
    can_replicate: Option<bool>,
    can_bypass_rls: Option<bool>,
    connection_limit: Option<i32>,
    valid_until: Option<String>,
    in_roles: Vec<crate::_internal::analysis::facts::RoleFact>,
    role_members: Vec<crate::_internal::analysis::facts::RoleFact>,
    admin_members: Vec<crate::_internal::analysis::facts::RoleFact>,
    unsupported: bool,
}

impl AstVisitor {
    /// Extract a role identifier or special role keyword (`CURRENT_USER`, `SESSION_USER`, `PUBLIC`).
    pub(super) fn extract_role(
        role_ref: &squawk_syntax::ast::RoleRef,
    ) -> crate::_internal::analysis::facts::RoleFact {
        let via_legacy_group_syntax = role_ref.group_token().is_some();
        if let Some(value) = role_ref.role_ref_value() {
            match value {
                squawk_syntax::ast::RoleRefValue::RoleNameRef(r) => {
                    if let Some(token) = r.ident_token().or_else(|| {
                        r.syntax()
                            .descendants_with_tokens()
                            .filter_map(|x| x.into_token())
                            .find(|t| {
                                t.kind() != SyntaxKind::WHITESPACE
                                    && t.kind() != SyntaxKind::COMMENT
                            })
                    }) {
                        return crate::_internal::analysis::facts::RoleFact::Named {
                            name: Self::resolve_identifier_token(token.text()),
                            via_legacy_group_syntax,
                        };
                    }
                }
                squawk_syntax::ast::RoleRefValue::RoleRefCurrentRole(_) => {
                    return crate::_internal::analysis::facts::RoleFact::CurrentRole;
                }
                squawk_syntax::ast::RoleRefValue::RoleRefCurrentUser(_) => {
                    return crate::_internal::analysis::facts::RoleFact::CurrentUser;
                }
                squawk_syntax::ast::RoleRefValue::RoleRefSessionUser(_) => {
                    return crate::_internal::analysis::facts::RoleFact::SessionUser;
                }
            }
        }
        if let Some(token) = role_ref
            .syntax()
            .descendants_with_tokens()
            .filter_map(|x| x.into_token())
            .find(|t| {
                t.kind() != SyntaxKind::WHITESPACE
                    && t.kind() != SyntaxKind::COMMENT
                    && t.kind() != SyntaxKind::GROUP_KW
            })
        {
            let name = Self::resolve_identifier_token(token.text());
            return crate::_internal::analysis::facts::RoleFact::Named {
                name,
                via_legacy_group_syntax,
            };
        }
        crate::_internal::analysis::facts::RoleFact::Unknown
    }

    pub(super) fn extract_role_node(
        role: &squawk_syntax::ast::Role,
    ) -> crate::_internal::analysis::facts::RoleFact {
        let is_group = role.syntax().parent().is_some_and(|p| {
            use squawk_syntax::SyntaxKind::*;
            matches!(p.kind(), CREATE_GROUP | DROP_GROUP | ALTER_GROUP)
        });
        if let Some(token) = role.ident_token() {
            return crate::_internal::analysis::facts::RoleFact::Named {
                name: Self::resolve_identifier_token(token.text()),
                via_legacy_group_syntax: is_group,
            };
        }
        if role.current_role_token().is_some() {
            return crate::_internal::analysis::facts::RoleFact::CurrentRole;
        }
        if role.current_user_token().is_some() {
            return crate::_internal::analysis::facts::RoleFact::CurrentUser;
        }
        if role.session_user_token().is_some() {
            return crate::_internal::analysis::facts::RoleFact::SessionUser;
        }
        crate::_internal::analysis::facts::RoleFact::Unknown
    }

    /// Extract `CREATE ROLE` (defaults to `NOLOGIN` unless `LOGIN` is specified).
    pub(super) fn extract_create_role(
        node: &squawk_syntax::ast::CreateRole,
    ) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.role()?.ident_token()?.text());
        Self::build_create_role_fact(name, node.role_option_list(), false)
    }

    /// Extract `CREATE USER` (identical to `CREATE ROLE` except it defaults to `LOGIN`).
    pub(super) fn extract_create_user(
        node: &squawk_syntax::ast::CreateUser,
    ) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.role()?.ident_token()?.text());
        Self::build_create_role_fact(name, node.role_option_list(), true)
    }

    /// Extract `CREATE GROUP` (alias for `CREATE ROLE`, defaulting to `NOLOGIN`).
    pub(super) fn extract_create_group(
        node: &squawk_syntax::ast::CreateGroup,
    ) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.role()?.ident_token()?.text());
        Self::build_create_role_fact(name, node.role_option_list(), false)
    }

    fn build_create_role_fact(
        name: String,
        options: Option<squawk_syntax::ast::RoleOptionList>,
        default_login: bool,
    ) -> Option<StatementFact> {
        let parsed = Self::parse_role_option_list(options, true);
        if parsed.unsupported {
            return None;
        }
        Some(StatementFact::CreateRole(
            crate::_internal::analysis::facts::CreateRoleFact {
                name,
                inherits: parsed.inherits.unwrap_or(true),
                can_login: parsed.can_login.unwrap_or(default_login),
                is_superuser: parsed.is_superuser.unwrap_or(false),
                can_create_db: parsed.can_create_db.unwrap_or(false),
                can_create_role: parsed.can_create_role.unwrap_or(false),
                can_replicate: parsed.can_replicate.unwrap_or(false),
                can_bypass_rls: parsed.can_bypass_rls.unwrap_or(false),
                connection_limit: parsed.connection_limit,
                valid_until: parsed.valid_until,
                in_roles: parsed.in_roles,
                role_members: parsed.role_members,
                admin_members: parsed.admin_members,
            },
        ))
    }

    /// Parse all PostgreSQL role attribute keywords (`SUPERUSER`, `CREATEDB`, `CREATEROLE`,
    /// `INHERIT`, `LOGIN`, `REPLICATION`, `BYPASSRLS`, `CONNECTION LIMIT`, `VALID UNTIL`,
    /// `IN ROLE`, `ROLE`, `ADMIN`). Returns `None` if an unrecognized option is present.
    fn parse_role_option_list(
        options: Option<squawk_syntax::ast::RoleOptionList>,
        allow_membership_clauses: bool,
    ) -> ExtractedRoleOptions {
        let mut out = ExtractedRoleOptions::default();
        let Some(options) = options else {
            return out;
        };
        for option in options.role_options() {
            match option {
                ast::RoleOption::RoleOptionInherit(_) => out.inherits = Some(true),
                ast::RoleOption::RoleOptionGeneric(option) => {
                    let text = option.syntax().text().to_string().to_ascii_lowercase();
                    match text.trim() {
                        "inherit" => out.inherits = Some(true),
                        "noinherit" => out.inherits = Some(false),
                        "login" => out.can_login = Some(true),
                        "nologin" => out.can_login = Some(false),
                        "superuser" | "createuser" => out.is_superuser = Some(true),
                        "nosuperuser" | "nocreateuser" => out.is_superuser = Some(false),
                        "createdb" => out.can_create_db = Some(true),
                        "nocreatedb" => out.can_create_db = Some(false),
                        "createrole" => out.can_create_role = Some(true),
                        "nocreaterole" => out.can_create_role = Some(false),
                        "replication" => out.can_replicate = Some(true),
                        "noreplication" => out.can_replicate = Some(false),
                        "bypassrls" => out.can_bypass_rls = Some(true),
                        "nobypassrls" => out.can_bypass_rls = Some(false),
                        "encrypted" | "unencrypted" => {}
                        _ => out.unsupported = true,
                    }
                }
                ast::RoleOption::RoleOptionConnectionLimit(cl) => {
                    if let Some(limit) = cl.expr().and_then(|e| Self::resolve_i32_expr(&e)) {
                        out.connection_limit = Some(limit);
                    } else {
                        out.unsupported = true;
                    }
                }
                ast::RoleOption::RoleOptionPassword(_)
                | ast::RoleOption::RoleOptionEncryptedPassword(_)
                | ast::RoleOption::RoleOptionSysid(_) => {}
                ast::RoleOption::RoleOptionValidUntil(vu) => {
                    out.valid_until = vu
                        .literal()
                        .and_then(|l| Self::resolve_string_literal(&l))
                        .or_else(|| vu.literal().map(|l| l.syntax().text().to_string()));
                }
                ast::RoleOption::RoleOptionInRole(ir) if allow_membership_clauses => {
                    if let Some(list) = ir.role_ref_list() {
                        out.in_roles
                            .extend(list.role_refs().map(|r| Self::extract_role(&r)));
                    }
                }
                ast::RoleOption::RoleOptionInGroup(ig) if allow_membership_clauses => {
                    if let Some(list) = ig.role_ref_list() {
                        out.in_roles
                            .extend(list.role_refs().map(|r| Self::extract_role(&r)));
                    }
                }
                ast::RoleOption::RoleOptionRole(rr) if allow_membership_clauses => {
                    if let Some(list) = rr.role_ref_list() {
                        out.role_members
                            .extend(list.role_refs().map(|r| Self::extract_role(&r)));
                    }
                }
                ast::RoleOption::RoleOptionUser(ru) if allow_membership_clauses => {
                    if let Some(list) = ru.role_ref_list() {
                        out.role_members
                            .extend(list.role_refs().map(|r| Self::extract_role(&r)));
                    }
                }
                ast::RoleOption::RoleOptionAdmin(ra) if allow_membership_clauses => {
                    if let Some(list) = ra.role_ref_list() {
                        out.admin_members
                            .extend(list.role_refs().map(|r| Self::extract_role(&r)));
                    }
                }
                _ => out.unsupported = true,
            }
        }
        out
    }

    /// Extract `ALTER ROLE`, covering attribute changes, `RENAME TO`, and `SET`/`RESET` config parameters.
    pub(super) fn extract_alter_role(
        node: &squawk_syntax::ast::AlterRole,
    ) -> Option<StatementFact> {
        let is_all_roles = node.all_token().is_some();
        let name = if is_all_roles {
            crate::_internal::analysis::facts::RoleFact::Unknown
        } else {
            Self::extract_role(&node.role_ref()?)
        };
        let in_database = node
            .in_database()
            .and_then(|db| db.database_ref())
            .and_then(|dr| dr.ident_token())
            .map(|t| Self::resolve_identifier_token(t.text()));

        let mut fact = crate::_internal::analysis::facts::AlterRoleFact {
            name,
            is_all_roles,
            in_database,
            ..Default::default()
        };

        if let Some(action) = node.action() {
            match action {
                ast::AlterRoleAction::RoleOptionList(ol) => {
                    let parsed = Self::parse_role_option_list(Some(ol), false);
                    if parsed.unsupported {
                        return None;
                    }
                    fact.inherits = parsed.inherits;
                    fact.can_login = parsed.can_login;
                    fact.is_superuser = parsed.is_superuser;
                    fact.can_create_db = parsed.can_create_db;
                    fact.can_create_role = parsed.can_create_role;
                    fact.can_replicate = parsed.can_replicate;
                    fact.can_bypass_rls = parsed.can_bypass_rls;
                    fact.connection_limit = parsed.connection_limit;
                    fact.valid_until = parsed.valid_until;
                }
                ast::AlterRoleAction::RoleRenameTo(rename) => {
                    fact.rename_to = rename
                        .role()
                        .and_then(|role| role.ident_token())
                        .map(|token| Self::resolve_identifier_token(token.text()));
                }
                ast::AlterRoleAction::SetConfigParam(scp) => {
                    fact.config_action = Some(Self::extract_set_config_param(&scp));
                }
                ast::AlterRoleAction::ResetConfigParam(rcp) => {
                    fact.config_action = Some(Self::extract_reset_config_param(&rcp));
                }
            }
        }
        Some(StatementFact::AlterRole(fact))
    }

    /// Extract `ALTER USER` (shares `ALTER ROLE` semantics).
    pub(super) fn extract_alter_user(
        node: &squawk_syntax::ast::AlterUser,
    ) -> Option<StatementFact> {
        let is_all_roles = node.all_token().is_some();
        let name = if is_all_roles {
            crate::_internal::analysis::facts::RoleFact::Unknown
        } else {
            Self::extract_role(&node.role_ref()?)
        };
        let in_database = node
            .in_database()
            .and_then(|db| db.database_ref())
            .and_then(|dr| dr.ident_token())
            .map(|t| Self::resolve_identifier_token(t.text()));

        let mut fact = crate::_internal::analysis::facts::AlterRoleFact {
            name,
            is_all_roles,
            in_database,
            ..Default::default()
        };

        if let Some(action) = node.action() {
            match action {
                ast::AlterUserAction::RoleOptionList(ol) => {
                    let parsed = Self::parse_role_option_list(Some(ol), false);
                    if parsed.unsupported {
                        return None;
                    }
                    fact.inherits = parsed.inherits;
                    fact.can_login = parsed.can_login;
                    fact.is_superuser = parsed.is_superuser;
                    fact.can_create_db = parsed.can_create_db;
                    fact.can_create_role = parsed.can_create_role;
                    fact.can_replicate = parsed.can_replicate;
                    fact.can_bypass_rls = parsed.can_bypass_rls;
                    fact.connection_limit = parsed.connection_limit;
                    fact.valid_until = parsed.valid_until;
                }
                ast::AlterUserAction::RoleRenameTo(rename) => {
                    fact.rename_to = rename
                        .role()
                        .and_then(|role| role.ident_token())
                        .map(|token| Self::resolve_identifier_token(token.text()));
                }
                ast::AlterUserAction::SetConfigParam(scp) => {
                    fact.config_action = Some(Self::extract_set_config_param(&scp));
                }
                ast::AlterUserAction::ResetConfigParam(rcp) => {
                    fact.config_action = Some(Self::extract_reset_config_param(&rcp));
                }
            }
        }
        Some(StatementFact::AlterRole(fact))
    }

    /// Extract `ALTER GROUP ... ADD/DROP USER` and `ALTER GROUP ... RENAME TO`.
    pub(super) fn extract_alter_group(
        node: &squawk_syntax::ast::AlterGroup,
    ) -> Option<StatementFact> {
        let name = Self::extract_role(&node.role_ref()?);
        let mut fact = crate::_internal::analysis::facts::AlterRoleFact {
            name,
            ..Default::default()
        };
        match node.action()? {
            ast::AlterGroupAction::AddUsers(add) => {
                let users = add.role_refs().map(|r| Self::extract_role(&r)).collect();
                fact.group_membership = Some(
                    crate::_internal::analysis::facts::AlterGroupMembershipActionFact::AddUsers(
                        users,
                    ),
                );
            }
            ast::AlterGroupAction::DropUsers(drop) => {
                let users = drop.role_refs().map(|r| Self::extract_role(&r)).collect();
                fact.group_membership = Some(
                    crate::_internal::analysis::facts::AlterGroupMembershipActionFact::DropUsers(
                        users,
                    ),
                );
            }
            ast::AlterGroupAction::RoleRenameTo(rename) => {
                fact.rename_to = rename
                    .role()
                    .and_then(|role| role.ident_token())
                    .map(|token| Self::resolve_identifier_token(token.text()));
            }
        }
        Some(StatementFact::AlterRole(fact))
    }

    /// Extract a `SET param = value` or `SET param FROM CURRENT` configuration action.
    pub(super) fn extract_set_config_param(
        scp: &ast::SetConfigParam,
    ) -> crate::_internal::analysis::facts::AlterRoleConfigActionFact {
        let param = scp
            .config_parameter_ref()
            .and_then(|cpr| cpr.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            .map(|qn| {
                if let Some(schema) = qn.schema {
                    format!("{}.{}", schema.resolve(), qn.name.resolve())
                } else {
                    qn.name.resolve()
                }
            })
            .unwrap_or_default();
        let (value, from_current) = match scp.config_assignment() {
            Some(ast::ConfigAssignment::FromCurrent(_)) => (None, true),
            Some(ast::ConfigAssignment::ToConfigValue(assignment))
                if assignment.default_token().is_some() =>
            {
                (None, false)
            }
            Some(ast::ConfigAssignment::ToConfigValue(assignment)) => {
                let joined = assignment
                    .config_values()
                    .map(|v| match v {
                        ast::ConfigValue::Literal(lit) => Self::resolve_string_literal(&lit)
                            .unwrap_or_else(|| lit.syntax().text().to_string()),
                        _ => v.syntax().text().to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                (Some(joined), false)
            }
            None => (None, false),
        };
        crate::_internal::analysis::facts::AlterRoleConfigActionFact::Set {
            param,
            value,
            from_current,
        }
    }

    /// Extract the configuration parameter name from a `RESET` target, or `None` for `RESET ALL`.
    pub(super) fn extract_reset_target_name(target: ast::ResetTarget) -> Option<String> {
        match target {
            ast::ResetTarget::All(_) => None,
            ast::ResetTarget::ConfigParameterRef(cpr) => cpr
                .path_ref()
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                .map(|qn| match qn.schema {
                    Some(schema) => format!("{}.{}", schema.resolve(), qn.name.resolve()),
                    None => qn.name.resolve(),
                }),
            ast::ResetTarget::ResetTimeZone(_) => Some("timezone".to_string()),
            ast::ResetTarget::ResetTransactionIsolation(_) => {
                Some("transaction_isolation".to_string())
            }
            ast::ResetTarget::SessionAuthorization(_) => Some("session_authorization".to_string()),
        }
    }

    /// Extract a `RESET param` or `RESET ALL` configuration action.
    pub(super) fn extract_reset_config_param(
        rcp: &ast::ResetConfigParam,
    ) -> crate::_internal::analysis::facts::AlterRoleConfigActionFact {
        let param = rcp.reset_target().and_then(Self::extract_reset_target_name);
        crate::_internal::analysis::facts::AlterRoleConfigActionFact::Reset { param }
    }

    pub(super) fn extract_drop_role(node: &squawk_syntax::ast::DropRole) -> Option<StatementFact> {
        Some(StatementFact::DropRole(
            crate::_internal::analysis::facts::DropRoleFact {
                names: Self::extract_drop_role_names(node.role_refs()),
                if_exists: node.if_exists().is_some(),
            },
        ))
    }

    pub(super) fn extract_drop_user(node: &squawk_syntax::ast::DropUser) -> Option<StatementFact> {
        Some(StatementFact::DropRole(
            crate::_internal::analysis::facts::DropRoleFact {
                names: Self::extract_drop_role_names(node.role_refs()),
                if_exists: node.if_exists().is_some(),
            },
        ))
    }

    pub(super) fn extract_drop_group(
        node: &squawk_syntax::ast::DropGroup,
    ) -> Option<StatementFact> {
        Some(StatementFact::DropRole(
            crate::_internal::analysis::facts::DropRoleFact {
                names: Self::extract_drop_role_names(node.role_refs()),
                if_exists: node.if_exists().is_some(),
            },
        ))
    }

    fn extract_drop_role_names(
        role_refs: squawk_syntax::ast::AstChildren<squawk_syntax::ast::RoleRef>,
    ) -> Vec<String> {
        role_refs
            .map(|r| match Self::extract_role(&r) {
                crate::_internal::analysis::facts::RoleFact::Named { name, .. } => name,
                _ => String::new(),
            })
            .collect()
    }

    /// Map a parsed privilege node (`SELECT`, `INSERT(col)`, `UPDATE(col)`, `ALL PRIVILEGES`,
    /// or role-membership name) into a `PrivilegeFact` and optional column list.
    pub(super) fn extract_privilege_from_revoke_command(
        cmd: &RevokeCommand,
        has_on_target: bool,
    ) -> crate::_internal::analysis::facts::PrivilegeFact {
        if cmd.select_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Select
        } else if cmd.insert_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Insert
        } else if cmd.update_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Update
        } else if cmd.delete_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Delete
        } else if cmd.truncate_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Truncate
        } else if cmd.references_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::References
        } else if cmd.trigger_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Trigger
        } else if cmd.execute_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Execute
        } else if cmd.create_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Create
        } else if cmd.temp_token().is_some() || cmd.temporary_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::Temporary
        } else if cmd.alter_token().is_some() && cmd.system_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::AlterSystem
        } else if cmd.all_token().is_some() {
            crate::_internal::analysis::facts::PrivilegeFact::All
        } else if let Some(ident) = cmd.ident_token() {
            let raw = ident.text().to_string();
            let name = Self::resolve_identifier_token(&raw);
            if has_on_target && !Self::identifier_from_token(&raw).quoted {
                match name.as_str() {
                    "maintain" => {
                        return crate::_internal::analysis::facts::PrivilegeFact::Maintain;
                    }
                    "usage" => return crate::_internal::analysis::facts::PrivilegeFact::Usage,
                    "connect" => return crate::_internal::analysis::facts::PrivilegeFact::Connect,
                    "set" => return crate::_internal::analysis::facts::PrivilegeFact::Set,
                    _ => {}
                }
            }
            crate::_internal::analysis::facts::PrivilegeFact::RoleMembership(name)
        } else if let Some(role_ref) = cmd.role_ref() {
            if !has_on_target {
                let raw = role_ref.syntax().text().to_string();
                let name = Self::resolve_identifier_token(raw.trim());
                return crate::_internal::analysis::facts::PrivilegeFact::RoleMembership(name);
            }
            if let Some(squawk_syntax::ast::RoleRefValue::RoleNameRef(r)) =
                role_ref.role_ref_value()
            {
                match r
                    .syntax()
                    .descendants_with_tokens()
                    .find_map(|t| t.into_token())
                {
                    Some(tok) if !tok.kind().is_trivia() => {
                        use SyntaxKind::*;
                        match tok.kind() {
                            INSERT_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Insert;
                            }
                            UPDATE_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Update;
                            }
                            DELETE_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Delete;
                            }
                            TRUNCATE_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Truncate;
                            }
                            TRIGGER_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Trigger;
                            }
                            EXECUTE_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Execute;
                            }
                            TEMP_KW | TEMPORARY_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Temporary;
                            }
                            SET_KW => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Set;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
                if let Some(ident) = r.ident_token() {
                    let raw = ident.text().to_string();
                    let name = Self::resolve_identifier_token(&raw);
                    if !Self::identifier_from_token(&raw).quoted {
                        match name.as_str() {
                            "insert" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Insert;
                            }
                            "update" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Update;
                            }
                            "delete" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Delete;
                            }
                            "maintain" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Maintain;
                            }
                            "usage" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Usage;
                            }
                            "connect" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Connect;
                            }
                            "set" => {
                                return crate::_internal::analysis::facts::PrivilegeFact::Set;
                            }
                            _ => {}
                        }
                    }
                    crate::_internal::analysis::facts::PrivilegeFact::RoleMembership(name)
                } else {
                    crate::_internal::analysis::facts::PrivilegeFact::Unknown
                }
            } else {
                let text = role_ref.syntax().text().to_string();
                match text.to_lowercase().as_str() {
                    "insert" => crate::_internal::analysis::facts::PrivilegeFact::Insert,
                    "update" => crate::_internal::analysis::facts::PrivilegeFact::Update,
                    "delete" => crate::_internal::analysis::facts::PrivilegeFact::Delete,
                    "maintain" => crate::_internal::analysis::facts::PrivilegeFact::Maintain,
                    "usage" => crate::_internal::analysis::facts::PrivilegeFact::Usage,
                    "connect" => crate::_internal::analysis::facts::PrivilegeFact::Connect,
                    "set" => crate::_internal::analysis::facts::PrivilegeFact::Set,
                    _ => crate::_internal::analysis::facts::PrivilegeFact::Unknown,
                }
            }
        } else if let Some(ident) = cmd.syntax().descendants().find_map(PathSegment::cast) {
            crate::_internal::analysis::facts::PrivilegeFact::Named(ident.text().to_string())
        } else {
            crate::_internal::analysis::facts::PrivilegeFact::Unknown
        }
    }

    pub(super) fn extract_column_ref_list(
        list: Option<squawk_syntax::ast::ColumnRefList>,
    ) -> Vec<String> {
        let Some(list) = list else {
            return Vec::new();
        };
        list.column_name_refs()
            .map(|c| Self::resolve_ast_identifier(&c))
            .collect()
    }

    /// Classify the object target of a `GRANT` or `REVOKE` statement across all 22 PostgreSQL
    /// privilege-bearing object families (`TABLE`, `SEQUENCE`, `FUNCTION`, `SCHEMA`, `TYPE`, etc.).
    pub(super) fn extract_grant_target_from_privilege_objects(
        po: Option<squawk_syntax::ast::PrivilegeObjects>,
        _syntax: &squawk_syntax::SyntaxNode,
    ) -> Option<crate::_internal::analysis::facts::GrantTarget> {
        use crate::_internal::analysis::facts::{FunctionSigFact, GrantTarget};
        use squawk_syntax::ast::PrivilegeObjects;
        let collect_schemas =
            |refs: squawk_syntax::ast::AstChildren<ast::SchemaRef>| -> Option<Vec<String>> {
                let schemas: Vec<_> = refs
                    .filter_map(|sr| {
                        sr.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect();
                (!schemas.is_empty()).then_some(schemas)
            };
        match po? {
            PrivilegeObjects::PrivilegeTable(obj) => {
                let names: Vec<_> = obj
                    .relation_name_refs()
                    .filter_map(|rn| {
                        rn.path_ref()
                            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Tables(names))
            }
            PrivilegeObjects::PrivilegeDefault(obj) => {
                let names: Vec<_> = obj
                    .relation_name_refs()
                    .filter_map(|rn| {
                        rn.path_ref()
                            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Tables(names))
            }
            PrivilegeObjects::PrivilegeAllTablesInSchema(pais) => {
                collect_schemas(pais.schema_refs()).map(GrantTarget::AllTablesInSchema)
            }
            PrivilegeObjects::PrivilegeSequence(seq) => {
                let names: Vec<_> = seq
                    .sequence_refs()
                    .filter_map(|sr| {
                        sr.path_ref()
                            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Sequences(names))
            }
            PrivilegeObjects::PrivilegeAllSequencesInSchema(asis) => {
                collect_schemas(asis.schema_refs()).map(GrantTarget::AllSequencesInSchema)
            }
            PrivilegeObjects::PrivilegeFunction(func) => {
                let sigs: Vec<_> = func
                    .function_sig_list()?
                    .function_sigs()
                    .filter_map(|sig| {
                        let path = sig.function_name_ref()?.path_ref()?;
                        Some(FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path)?,
                            params: Self::extract_procedure_signature_params(sig.param_list()),
                        })
                    })
                    .collect();
                (!sigs.is_empty()).then_some(GrantTarget::Functions(sigs))
            }
            PrivilegeObjects::PrivilegeProcedure(proc_obj) => {
                let sigs: Vec<_> = proc_obj
                    .procedure_sig_list()?
                    .procedure_sigs()
                    .filter_map(|sig| {
                        let path = sig.procedure_name_ref()?.path_ref()?;
                        Some(FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path)?,
                            params: Self::extract_procedure_signature_params(sig.param_list()),
                        })
                    })
                    .collect();
                (!sigs.is_empty()).then_some(GrantTarget::Procedures(sigs))
            }
            PrivilegeObjects::PrivilegeRoutine(rout_obj) => {
                let sigs: Vec<_> = rout_obj
                    .routine_sig_list()?
                    .routine_sigs()
                    .filter_map(|sig| {
                        let path = sig.routine_name_ref()?.path_ref()?;
                        Some(FunctionSigFact {
                            name: Self::path_ref_to_qualified_name(&path)?,
                            params: Self::extract_procedure_signature_params(sig.param_list()),
                        })
                    })
                    .collect();
                (!sigs.is_empty()).then_some(GrantTarget::Routines(sigs))
            }
            PrivilegeObjects::PrivilegeAllFunctionsInSchema(afis) => {
                collect_schemas(afis.schema_refs()).map(GrantTarget::AllFunctionsInSchema)
            }
            PrivilegeObjects::PrivilegeAllProceduresInSchema(apis) => {
                collect_schemas(apis.schema_refs()).map(GrantTarget::AllProceduresInSchema)
            }
            PrivilegeObjects::PrivilegeAllRoutinesInSchema(aris) => {
                collect_schemas(aris.schema_refs()).map(GrantTarget::AllRoutinesInSchema)
            }
            PrivilegeObjects::PrivilegeSchema(sch) => {
                collect_schemas(sch.schema_refs()).map(GrantTarget::Schemas)
            }
            PrivilegeObjects::PrivilegeDatabase(db) => {
                let names: Vec<_> = db
                    .database_refs()
                    .filter_map(|dr| {
                        dr.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Databases(names))
            }
            PrivilegeObjects::PrivilegeDomain(dom) => {
                let names: Vec<_> = dom
                    .domain_refs()
                    .filter_map(|dr| {
                        dr.path_ref()
                            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Domains(names))
            }
            PrivilegeObjects::PrivilegeType(ty) => {
                let names: Vec<_> = ty
                    .type_name_refs()
                    .filter_map(|tr| {
                        tr.path_ref()
                            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Types(names))
            }
            PrivilegeObjects::PrivilegeTablespace(ts) => {
                let names: Vec<_> = ts
                    .tablespace_refs()
                    .filter_map(|tr| {
                        tr.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Tablespaces(names))
            }
            PrivilegeObjects::PrivilegeForeignDataWrapper(fdw) => {
                let names: Vec<_> = fdw
                    .foreign_data_wrapper_refs()
                    .filter_map(|r| {
                        r.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::ForeignDataWrappers(names))
            }
            PrivilegeObjects::PrivilegeForeignServer(srv) => {
                let names: Vec<_> = srv
                    .server_refs()
                    .filter_map(|r| {
                        r.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::ForeignServers(names))
            }
            PrivilegeObjects::PrivilegeLanguage(lang) => {
                let names: Vec<_> = lang
                    .language_refs()
                    .filter_map(|r| {
                        r.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Languages(names))
            }
            PrivilegeObjects::PrivilegeLargeObject(lo) => {
                let oids: Vec<_> = lo
                    .exprs()
                    .map(|e| e.syntax().text().to_string().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                (!oids.is_empty()).then_some(GrantTarget::LargeObjects(oids))
            }
            PrivilegeObjects::PrivilegeParameter(param) => {
                let names: Vec<_> = param
                    .config_parameter_refs()
                    .filter_map(|cpr| cpr.path_ref())
                    .filter_map(|pr| Self::path_ref_to_qualified_name(&pr))
                    .map(|qn| {
                        if let Some(schema) = qn.schema {
                            format!("{}.{}", schema.resolve(), qn.name.resolve())
                        } else {
                            qn.name.resolve()
                        }
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::Parameters(names))
            }
            PrivilegeObjects::PrivilegePropertyGraph(pg) => {
                let names: Vec<_> = pg
                    .property_graph_refs()
                    .filter_map(|r| {
                        r.path_ref()
                            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    })
                    .collect();
                (!names.is_empty()).then_some(GrantTarget::PropertyGraphs(names))
            }
        }
    }

    /// Extract PostgreSQL 16+ role membership options (`WITH ADMIN/INHERIT/SET OPTION`).
    pub(super) fn extract_role_membership_option(
        option: &squawk_syntax::ast::GrantRoleOption,
    ) -> Option<crate::_internal::analysis::facts::RoleMembershipOptionFact> {
        let name = option
            .grant_role_option_name()?
            .syntax()
            .text()
            .to_string()
            .trim()
            .to_ascii_lowercase();
        let value = if option.false_token().is_some() {
            false
        } else if option.true_token().is_some() || option.option_token().is_some() {
            true
        } else {
            return None;
        };
        match name.as_str() {
            "admin" => {
                Some(crate::_internal::analysis::facts::RoleMembershipOptionFact::Admin(value))
            }
            "inherit" => {
                Some(crate::_internal::analysis::facts::RoleMembershipOptionFact::Inherit(value))
            }
            "set" => Some(crate::_internal::analysis::facts::RoleMembershipOptionFact::Set(value)),
            _ => None,
        }
    }
}
