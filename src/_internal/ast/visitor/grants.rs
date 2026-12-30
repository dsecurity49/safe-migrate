//! AST extraction for privilege and ownership commands (`GRANT`, `REVOKE`,
//! `ALTER DEFAULT PRIVILEGES`, `REASSIGN OWNED BY`, and `DROP OWNED BY`).

use super::*;

impl AstVisitor {
    /// Separate privilege kinds into statement-wide privileges (`PrivilegeSpec`) and
    /// column-specific privileges (such as `GRANT SELECT (id, email) ON users`).
    fn extract_privileges_and_columns(
        privileges: Option<ast::Privileges>,
        has_on_target: bool,
    ) -> (
        crate::_internal::analysis::facts::PrivilegeSpec,
        Vec<(
            crate::_internal::analysis::facts::PrivilegeFact,
            Vec<String>,
        )>,
    ) {
        let mut column_privileges = Vec::new();
        let spec = match privileges {
            Some(ast::Privileges::AllPrivileges(all)) => {
                let cols = Self::extract_column_ref_list(all.column_ref_list());
                if !cols.is_empty() {
                    column_privileges
                        .push((crate::_internal::analysis::facts::PrivilegeFact::All, cols));
                    crate::_internal::analysis::facts::PrivilegeSpec::List(Vec::new())
                } else {
                    crate::_internal::analysis::facts::PrivilegeSpec::All
                }
            }
            Some(ast::Privileges::RevokeCommandList(commands)) => {
                let mut list = Vec::new();
                for command in commands.revoke_commands() {
                    let priv_fact =
                        Self::extract_privilege_from_revoke_command(&command, has_on_target);
                    let cols = Self::extract_column_ref_list(command.column_ref_list());
                    if !cols.is_empty() {
                        column_privileges.push((priv_fact, cols));
                    } else {
                        list.push(priv_fact);
                    }
                }
                crate::_internal::analysis::facts::PrivilegeSpec::List(list)
            }
            None => crate::_internal::analysis::facts::PrivilegeSpec::List(Vec::new()),
        };
        (spec, column_privileges)
    }

    /// Extract a `GRANT` statement (either object privileges or role-to-role membership).
    pub(super) fn extract_grant(node: &Grant) -> Option<StatementFact> {
        let has_on_target = node.on_privilege_objects_clause().is_some();
        let (privileges, column_privileges) =
            Self::extract_privileges_and_columns(node.privileges(), has_on_target);

        let target = if let Some(objects) = node
            .on_privilege_objects_clause()
            .and_then(|clause| clause.privilege_objects())
        {
            Self::extract_grant_target_from_privilege_objects(Some(objects), node.syntax())?
        } else {
            if !column_privileges.is_empty() {
                return None;
            }
            let crate::_internal::analysis::facts::PrivilegeSpec::List(items) = &privileges else {
                return None;
            };
            let roles = items
                .iter()
                .map(|item| match item {
                    crate::_internal::analysis::facts::PrivilegeFact::RoleMembership(name) => {
                        Some(name.clone())
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            if roles.is_empty() {
                return None;
            }
            crate::_internal::analysis::facts::GrantTarget::Roles(roles)
        };

        let grantees = node
            .role_ref_list()
            .map(|rrl| rrl.role_refs().map(|r| Self::extract_role(&r)).collect())
            .unwrap_or_default();
        let (with_grant_option, role_options) = match node.grant_with_clause() {
            None => (false, Vec::new()),
            Some(clause) if clause.grant_option().is_some() => (true, Vec::new()),
            Some(clause) => {
                let list = clause.grant_role_option_list()?;
                let options = list
                    .grant_role_options()
                    .map(|option| Self::extract_role_membership_option(&option))
                    .collect::<Option<Vec<_>>>()?;
                (false, options)
            }
        };
        let granted_by = node
            .granted_by_clause()
            .and_then(|clause| clause.role_ref())
            .map(|role| Self::extract_role(&role));

        Some(StatementFact::Grant(
            crate::_internal::analysis::facts::GrantFact {
                privileges,
                column_privileges,
                target,
                grantees,
                with_grant_option,
                role_options,
                granted_by,
            },
        ))
    }

    /// Extract a `REVOKE` statement, including `GRANT OPTION FOR` and `CASCADE` modifiers.
    pub(super) fn extract_revoke(node: &Revoke) -> Option<StatementFact> {
        let (grant_option_only, role_option) = match node.revoke_option_for() {
            None => (false, None),
            Some(ast::RevokeOptionFor::GrantOptionFor(_)) => (true, None),
            Some(ast::RevokeOptionFor::AdminOptionFor(_)) => (
                false,
                Some(crate::_internal::analysis::facts::RoleMembershipOptionFact::Admin(false)),
            ),
            Some(ast::RevokeOptionFor::InheritOptionFor(_)) => (
                false,
                Some(crate::_internal::analysis::facts::RoleMembershipOptionFact::Inherit(false)),
            ),
            Some(ast::RevokeOptionFor::SetOptionFor(_)) => (
                false,
                Some(crate::_internal::analysis::facts::RoleMembershipOptionFact::Set(false)),
            ),
        };

        let has_on_target = node.on_privilege_objects_clause().is_some();
        let (privileges, column_privileges) =
            Self::extract_privileges_and_columns(node.privileges(), has_on_target);

        let target = if let Some(objects) = node
            .on_privilege_objects_clause()
            .and_then(|clause| clause.privilege_objects())
        {
            Self::extract_grant_target_from_privilege_objects(Some(objects), node.syntax())?
        } else {
            if !column_privileges.is_empty() {
                return None;
            }
            let crate::_internal::analysis::facts::PrivilegeSpec::List(items) = &privileges else {
                return None;
            };
            let roles = items
                .iter()
                .map(|item| match item {
                    crate::_internal::analysis::facts::PrivilegeFact::RoleMembership(name) => {
                        Some(name.clone())
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            if roles.is_empty() {
                return None;
            }
            crate::_internal::analysis::facts::GrantTarget::Roles(roles)
        };

        let revokees = node
            .role_ref_list()
            .map(|rrl| rrl.role_refs().map(|r| Self::extract_role(&r)).collect())
            .unwrap_or_default();
        let granted_by = node
            .granted_by_clause()
            .and_then(|clause| clause.role_ref())
            .map(|role| Self::extract_role(&role));
        let cascade = Self::is_cascade(node.drop_behavior());

        Some(StatementFact::Revoke(
            crate::_internal::analysis::facts::RevokeFact {
                grant_option_only,
                role_option,
                privileges,
                column_privileges,
                target,
                revokees,
                granted_by,
                cascade,
            },
        ))
    }

    /// Extract `ALTER DEFAULT PRIVILEGES [FOR ROLE ...] [IN SCHEMA ...] GRANT/REVOKE ...`.
    pub(super) fn extract_alter_default_privileges(
        node: &ast::AlterDefaultPrivileges,
    ) -> Option<StatementFact> {
        use crate::_internal::analysis::facts::{
            AlterDefaultPrivilegesActionFact, AlterDefaultPrivilegesFact,
            DefaultPrivilegeTargetFact,
        };
        let mut for_roles = Vec::new();
        let mut in_schemas = Vec::new();
        for option in node.options() {
            match option {
                ast::DefaultPrivilegesOption::ForRoles(fr) => {
                    if let Some(rrl) = fr.role_ref_list() {
                        for_roles.extend(rrl.role_refs().map(|r| Self::extract_role(&r)));
                    }
                }
                ast::DefaultPrivilegesOption::InSchemas(is) => {
                    in_schemas.extend(is.schema_refs().filter_map(|sr| {
                        sr.ident_token()
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    }));
                }
            }
        }

        let map_target = |pt: ast::PrivilegeTarget| match pt {
            ast::PrivilegeTarget::PrivilegeTargetTables(_) => DefaultPrivilegeTargetFact::Tables,
            ast::PrivilegeTarget::PrivilegeTargetSequences(_) => {
                DefaultPrivilegeTargetFact::Sequences
            }
            ast::PrivilegeTarget::PrivilegeTargetFunctions(_) => {
                DefaultPrivilegeTargetFact::Functions
            }
            ast::PrivilegeTarget::PrivilegeTargetRoutines(_) => {
                DefaultPrivilegeTargetFact::Routines
            }
            ast::PrivilegeTarget::PrivilegeTargetTypes(_) => DefaultPrivilegeTargetFact::Types,
            ast::PrivilegeTarget::PrivilegeTargetSchemas(_) => DefaultPrivilegeTargetFact::Schemas,
            ast::PrivilegeTarget::PrivilegeTargetLargeObjects(_) => {
                DefaultPrivilegeTargetFact::LargeObjects
            }
        };

        let action = match node.action()? {
            ast::AlterDefaultPrivilegesAction::GrantDefaultPrivileges(g) => {
                let (privileges, column_privileges) =
                    Self::extract_privileges_and_columns(g.privileges(), true);
                let target = map_target(g.privilege_target()?);
                let grantees = g
                    .role_ref_list()
                    .map(|rrl| rrl.role_refs().map(|r| Self::extract_role(&r)).collect())
                    .unwrap_or_default();
                let with_grant_option = g
                    .grant_with_clause()
                    .is_some_and(|c| c.grant_option().is_some());
                AlterDefaultPrivilegesActionFact::Grant {
                    privileges,
                    column_privileges,
                    target,
                    grantees,
                    with_grant_option,
                }
            }
            ast::AlterDefaultPrivilegesAction::RevokeDefaultPrivileges(r) => {
                let (privileges, column_privileges) =
                    Self::extract_privileges_and_columns(r.privileges(), true);
                let target = map_target(r.privilege_target()?);
                let revokees = r
                    .role_ref_list()
                    .map(|rrl| rrl.role_refs().map(|r| Self::extract_role(&r)).collect())
                    .unwrap_or_default();
                let grant_option_only = r.grant_option_for().is_some();
                let cascade = Self::is_cascade(r.drop_behavior());
                AlterDefaultPrivilegesActionFact::Revoke {
                    grant_option_only,
                    privileges,
                    column_privileges,
                    target,
                    revokees,
                    cascade,
                }
            }
        };

        Some(StatementFact::AlterDefaultPrivileges(
            AlterDefaultPrivilegesFact {
                for_roles,
                in_schemas,
                action,
            },
        ))
    }

    /// Extract `REASSIGN OWNED BY old_role [, ...] TO new_role`.
    pub(super) fn extract_reassign(node: &ast::Reassign) -> Option<StatementFact> {
        let mut lists: Vec<ast::RoleRefList> = node
            .syntax()
            .children()
            .filter_map(ast::RoleRefList::cast)
            .collect();
        if lists.len() != 2 {
            return None;
        }
        let after = lists.pop()?;
        let before = lists.pop()?;
        let old_roles: Vec<_> = before.role_refs().map(|r| Self::extract_role(&r)).collect();
        let new_role = after.role_refs().next().map(|r| Self::extract_role(&r))?;
        if old_roles.is_empty() {
            return None;
        }
        Some(StatementFact::ReassignOwned(
            crate::_internal::analysis::facts::ReassignOwnedFact {
                old_roles,
                new_role,
            },
        ))
    }

    /// Extract `DROP OWNED BY role [, ...] [CASCADE | RESTRICT]`.
    pub(super) fn extract_drop_owned(node: &ast::DropOwned) -> Option<StatementFact> {
        let roles: Vec<_> = node
            .role_ref_list()?
            .role_refs()
            .map(|r| Self::extract_role(&r))
            .collect();
        if roles.is_empty() {
            return None;
        }
        Some(StatementFact::DropOwned(
            crate::_internal::analysis::facts::DropOwnedFact {
                roles,
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }
}
