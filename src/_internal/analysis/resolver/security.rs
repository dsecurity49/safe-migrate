//! Resolution for roles, privileges (`GRANT`/`REVOKE`/`ALTER DEFAULT PRIVILEGES`),
//! ownership reassignment (`REASSIGN OWNED`/`DROP OWNED`), databases, and `SET ROLE`.

use super::Resolver;
use crate::_internal::analysis::facts::{
    AlterDatabaseFact, AlterDefaultPrivilegesFact, AlterRoleFact, CreateDatabaseFact,
    CreateRoleFact, DropDatabaseFact, DropOwnedFact, DropRoleFact, GrantFact, GrantTarget,
    ReassignOwnedFact, RevokeFact, RoleFact,
};
use crate::_internal::analysis::mutations::{
    AlterDatabaseMutation, AlterDefaultPrivilegesMutation, AlterRoleMutation,
    CreateDatabaseMutation, CreateRoleMutation, DropDatabaseMutation, DropOwnedMutation,
    DropRoleMutation, GrantMutation, Mutation, ReassignOwnedMutation, ResolvedGrantTarget,
    RevokeMutation,
};
use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::ast::identifiers::ObjectId;

impl Resolver {
    /// Resolves object names inside a `GRANT` or `REVOKE` target clause against the active `search_path`.
    fn resolve_grant_target(target: &GrantTarget, state: &AnalysisState) -> ResolvedGrantTarget {
        match target {
            GrantTarget::Tables(names) => ResolvedGrantTarget::Tables(
                names
                    .iter()
                    .map(|name| Self::resolve_relation_lookup_name(name, state))
                    .collect(),
            ),
            GrantTarget::AllTablesInSchema(schemas) => {
                ResolvedGrantTarget::AllTablesInSchema(schemas.clone())
            }
            GrantTarget::Sequences(names) => ResolvedGrantTarget::Sequences(
                names
                    .iter()
                    .map(|name| Self::resolve_relation_lookup_name(name, state))
                    .collect(),
            ),
            GrantTarget::AllSequencesInSchema(schemas) => {
                ResolvedGrantTarget::AllSequencesInSchema(schemas.clone())
            }
            GrantTarget::Functions(sigs) => ResolvedGrantTarget::Functions(
                sigs.iter()
                    .map(|sig| {
                        Self::resolve_routine_lookup_name_filtered(
                            &sig.name,
                            &sig.params,
                            state,
                            |kind| {
                                !matches!(
                                    kind,
                                    crate::_internal::model::function::RoutineKind::Procedure
                                )
                            },
                        )
                    })
                    .collect(),
            ),
            GrantTarget::Procedures(sigs) => ResolvedGrantTarget::Procedures(
                sigs.iter()
                    .map(|sig| {
                        Self::resolve_routine_lookup_name_filtered(
                            &sig.name,
                            &sig.params,
                            state,
                            |kind| {
                                matches!(
                                    kind,
                                    crate::_internal::model::function::RoutineKind::Procedure
                                )
                            },
                        )
                    })
                    .collect(),
            ),
            GrantTarget::Routines(sigs) => ResolvedGrantTarget::Routines(
                sigs.iter()
                    .map(|sig| Self::resolve_routine_lookup_name(&sig.name, &sig.params, state))
                    .collect(),
            ),
            GrantTarget::AllFunctionsInSchema(schemas) => {
                ResolvedGrantTarget::AllFunctionsInSchema(schemas.clone())
            }
            GrantTarget::AllProceduresInSchema(schemas) => {
                ResolvedGrantTarget::AllProceduresInSchema(schemas.clone())
            }
            GrantTarget::AllRoutinesInSchema(schemas) => {
                ResolvedGrantTarget::AllRoutinesInSchema(schemas.clone())
            }
            GrantTarget::Schemas(schemas) => ResolvedGrantTarget::Schemas(schemas.clone()),
            GrantTarget::Databases(dbs) => ResolvedGrantTarget::Databases(dbs.clone()),
            GrantTarget::Domains(names) => ResolvedGrantTarget::Domains(
                names
                    .iter()
                    .map(|name| Self::resolve_type_lookup_name(name, state))
                    .collect(),
            ),
            GrantTarget::Types(names) => ResolvedGrantTarget::Types(
                names
                    .iter()
                    .map(|name| Self::resolve_type_lookup_name(name, state))
                    .collect(),
            ),
            GrantTarget::Tablespaces(ts) => ResolvedGrantTarget::Tablespaces(ts.clone()),
            GrantTarget::ForeignDataWrappers(fdw) => {
                ResolvedGrantTarget::ForeignDataWrappers(fdw.clone())
            }
            GrantTarget::ForeignServers(srv) => ResolvedGrantTarget::ForeignServers(srv.clone()),
            GrantTarget::Languages(langs) => ResolvedGrantTarget::Languages(langs.clone()),
            GrantTarget::LargeObjects(los) => ResolvedGrantTarget::LargeObjects(los.clone()),
            GrantTarget::Parameters(params) => ResolvedGrantTarget::Parameters(params.clone()),
            GrantTarget::PropertyGraphs(names) => ResolvedGrantTarget::PropertyGraphs(
                names
                    .iter()
                    .map(|name| Self::resolve_relation_lookup_name(name, state))
                    .collect(),
            ),
            GrantTarget::Roles(names) => ResolvedGrantTarget::Roles(
                names.iter().map(|name| ObjectId::new("", name)).collect(),
            ),
        }
    }

    /// Resolves a `CREATE ROLE`/`USER`/`GROUP` fact.
    pub(super) fn resolve_create_role(fact: &CreateRoleFact) -> Mutation {
        Mutation::CreateRole(CreateRoleMutation {
            name: fact.name.clone(),
            inherits: fact.inherits,
            can_login: fact.can_login,
            is_superuser: fact.is_superuser,
            can_create_db: fact.can_create_db,
            can_create_role: fact.can_create_role,
            can_replicate: fact.can_replicate,
            can_bypass_rls: fact.can_bypass_rls,
            connection_limit: fact.connection_limit,
            valid_until: fact.valid_until.clone(),
            in_roles: fact.in_roles.clone(),
            role_members: fact.role_members.clone(),
            admin_members: fact.admin_members.clone(),
        })
    }

    /// Resolves an `ALTER ROLE`/`USER`/`GROUP` fact.
    pub(super) fn resolve_alter_role(fact: &AlterRoleFact) -> Mutation {
        Mutation::AlterRole(AlterRoleMutation {
            name: fact.name.clone(),
            is_all_roles: fact.is_all_roles,
            in_database: fact.in_database.clone(),
            inherits: fact.inherits,
            can_login: fact.can_login,
            is_superuser: fact.is_superuser,
            can_create_db: fact.can_create_db,
            can_create_role: fact.can_create_role,
            can_replicate: fact.can_replicate,
            can_bypass_rls: fact.can_bypass_rls,
            connection_limit: fact.connection_limit,
            valid_until: fact.valid_until.clone(),
            rename_to: fact.rename_to.clone(),
            group_membership: fact.group_membership.clone(),
            config_action: fact.config_action.clone(),
        })
    }

    /// Resolves a `DROP ROLE`/`USER`/`GROUP` fact.
    pub(super) fn resolve_drop_role(fact: &DropRoleFact) -> Mutation {
        Mutation::DropRole(DropRoleMutation {
            names: fact.names.clone(),
            if_exists: fact.if_exists,
        })
    }

    /// Resolves a `GRANT` fact and its target objects.
    pub(super) fn resolve_grant(fact: &GrantFact, state: &AnalysisState) -> Mutation {
        Mutation::Grant(GrantMutation {
            privileges: fact.privileges.clone(),
            column_privileges: fact.column_privileges.clone(),
            target: Self::resolve_grant_target(&fact.target, state),
            grantees: fact.grantees.clone(),
            with_grant_option: fact.with_grant_option,
            role_options: fact.role_options.clone(),
            granted_by: fact.granted_by.clone(),
        })
    }

    /// Resolves a `REVOKE` fact and its target objects.
    pub(super) fn resolve_revoke(fact: &RevokeFact, state: &AnalysisState) -> Mutation {
        Mutation::Revoke(RevokeMutation {
            grant_option_only: fact.grant_option_only,
            role_option: fact.role_option,
            privileges: fact.privileges.clone(),
            column_privileges: fact.column_privileges.clone(),
            target: Self::resolve_grant_target(&fact.target, state),
            revokees: fact.revokees.clone(),
            granted_by: fact.granted_by.clone(),
            cascade: fact.cascade,
        })
    }

    pub(super) fn resolve_alter_default_privileges(fact: &AlterDefaultPrivilegesFact) -> Mutation {
        Mutation::AlterDefaultPrivileges(AlterDefaultPrivilegesMutation {
            for_roles: fact.for_roles.clone(),
            in_schemas: fact.in_schemas.clone(),
            action: fact.action.clone(),
        })
    }

    pub(super) fn resolve_reassign_owned(fact: &ReassignOwnedFact) -> Mutation {
        Mutation::ReassignOwned(ReassignOwnedMutation {
            old_roles: fact.old_roles.clone(),
            new_role: fact.new_role.clone(),
        })
    }

    pub(super) fn resolve_drop_owned(fact: &DropOwnedFact) -> Mutation {
        Mutation::DropOwned(DropOwnedMutation {
            roles: fact.roles.clone(),
            cascade: fact.cascade,
        })
    }

    pub(super) fn resolve_create_database(fact: &CreateDatabaseFact) -> Mutation {
        Mutation::CreateDatabase(CreateDatabaseMutation {
            name: fact.name.clone(),
            options: fact.options.clone(),
        })
    }

    pub(super) fn resolve_alter_database(fact: &AlterDatabaseFact) -> Mutation {
        Mutation::AlterDatabase(AlterDatabaseMutation {
            id: ObjectId::new("", fact.name.name.resolve()),
            action: fact.action.clone(),
        })
    }

    pub(super) fn resolve_drop_database(fact: &DropDatabaseFact) -> Mutation {
        Mutation::DropDatabase(DropDatabaseMutation {
            id: ObjectId::new("", fact.name.name.resolve()),
            if_exists: fact.if_exists,
        })
    }

    pub(super) fn resolve_set_role(
        role: &Option<RoleFact>,
        local: bool,
        is_session_auth: bool,
    ) -> Mutation {
        Mutation::SwitchRole {
            role: role.clone(),
            local,
            is_session_auth,
        }
    }
}
