//! AST fact types for roles, privileges (`GRANT`/`REVOKE`/`ALTER DEFAULT PRIVILEGES`),
//! row-level security policies, rewrite rules, and triggers.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum RoleFact {
    #[default]
    Unknown,
    Named {
        name: String,
        via_legacy_group_syntax: bool,
    },
    CurrentUser,
    CurrentRole,
    SessionUser,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub(crate) struct CreateRoleFact {
    pub name: String,
    pub inherits: bool,
    pub can_login: bool,
    pub is_superuser: bool,
    pub can_create_db: bool,
    pub can_create_role: bool,
    pub can_replicate: bool,
    pub can_bypass_rls: bool,
    pub connection_limit: Option<i32>,
    pub valid_until: Option<String>,
    pub in_roles: Vec<RoleFact>,
    pub role_members: Vec<RoleFact>,
    pub admin_members: Vec<RoleFact>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub(crate) struct AlterRoleFact {
    pub name: RoleFact,
    pub is_all_roles: bool,
    pub in_database: Option<String>,
    pub inherits: Option<bool>,
    pub can_login: Option<bool>,
    pub is_superuser: Option<bool>,
    pub can_create_db: Option<bool>,
    pub can_create_role: Option<bool>,
    pub can_replicate: Option<bool>,
    pub can_bypass_rls: Option<bool>,
    pub connection_limit: Option<i32>,
    pub valid_until: Option<String>,
    pub rename_to: Option<String>,
    pub group_membership: Option<AlterGroupMembershipActionFact>,
    pub config_action: Option<AlterRoleConfigActionFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropRoleFact {
    pub names: Vec<String>,
    pub if_exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GrantFact {
    pub privileges: PrivilegeSpec,
    pub column_privileges: Vec<(PrivilegeFact, Vec<String>)>,
    pub target: GrantTarget,
    pub grantees: Vec<RoleFact>,
    pub with_grant_option: bool,
    pub role_options: Vec<RoleMembershipOptionFact>,
    pub granted_by: Option<RoleFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RevokeFact {
    pub grant_option_only: bool,
    pub role_option: Option<RoleMembershipOptionFact>,
    pub privileges: PrivilegeSpec,
    pub column_privileges: Vec<(PrivilegeFact, Vec<String>)>,
    pub target: GrantTarget,
    pub revokees: Vec<RoleFact>,
    pub granted_by: Option<RoleFact>,
    pub cascade: bool,
}

/// Per-membership option supported by PostgreSQL 16+ role grants. The option
/// name and value are kept typed at extraction time so state transitions never
/// need to infer semantics from raw SQL text.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum RoleMembershipOptionFact {
    Admin(bool),
    Inherit(bool),
    Set(bool),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PrivilegeSpec {
    All,
    List(Vec<PrivilegeFact>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PrivilegeFact {
    Select,
    Insert,
    Update,
    Delete,
    Truncate,
    References,
    Trigger,
    Maintain,
    Usage,
    Execute,
    Create,
    Connect,
    Temporary,
    Set,
    AlterSystem,
    All,
    Named(String),
    RoleMembership(String),
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum GrantTarget {
    Tables(Vec<QualifiedName>),
    AllTablesInSchema(Vec<String>),
    Sequences(Vec<QualifiedName>),
    AllSequencesInSchema(Vec<String>),
    Functions(Vec<FunctionSigFact>),
    Procedures(Vec<FunctionSigFact>),
    Routines(Vec<FunctionSigFact>),
    AllFunctionsInSchema(Vec<String>),
    AllProceduresInSchema(Vec<String>),
    AllRoutinesInSchema(Vec<String>),
    Schemas(Vec<String>),
    Databases(Vec<String>),
    Domains(Vec<QualifiedName>),
    Types(Vec<QualifiedName>),
    Tablespaces(Vec<String>),
    ForeignDataWrappers(Vec<String>),
    ForeignServers(Vec<String>),
    Languages(Vec<String>),
    LargeObjects(Vec<String>),
    Parameters(Vec<String>),
    PropertyGraphs(Vec<QualifiedName>),
    Roles(Vec<String>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterGroupMembershipActionFact {
    AddUsers(Vec<RoleFact>),
    DropUsers(Vec<RoleFact>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AlterRoleConfigActionFact {
    Set {
        param: String,
        value: Option<String>,
        from_current: bool,
    },
    Reset {
        param: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DefaultPrivilegeTargetFact {
    Tables,
    Sequences,
    Functions,
    Routines,
    Types,
    Schemas,
    LargeObjects,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterDefaultPrivilegesActionFact {
    Grant {
        privileges: PrivilegeSpec,
        column_privileges: Vec<(PrivilegeFact, Vec<String>)>,
        target: DefaultPrivilegeTargetFact,
        grantees: Vec<RoleFact>,
        with_grant_option: bool,
    },
    Revoke {
        grant_option_only: bool,
        privileges: PrivilegeSpec,
        column_privileges: Vec<(PrivilegeFact, Vec<String>)>,
        target: DefaultPrivilegeTargetFact,
        revokees: Vec<RoleFact>,
        cascade: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterDefaultPrivilegesFact {
    pub for_roles: Vec<RoleFact>,
    pub in_schemas: Vec<String>,
    pub action: AlterDefaultPrivilegesActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ReassignOwnedFact {
    pub old_roles: Vec<RoleFact>,
    pub new_role: RoleFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropOwnedFact {
    pub roles: Vec<RoleFact>,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterPolicyActionFact {
    RenameTo(String),
    AlterOptions {
        roles: Option<Vec<RoleFact>>,
        using_columns: Option<Vec<String>>,
        check_columns: Option<Vec<String>>,
        using_always_false: bool,
        using_always_true: bool,
        check_always_true: bool,
        has_using_clause: bool,
        has_check_clause: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterPolicyFact {
    pub name: String,
    pub table: QualifiedName,
    pub action: AlterPolicyActionFact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum RuleEventFact {
    Select,
    Insert,
    Update,
    Delete,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateRuleFact {
    pub name: String,
    pub table: QualifiedName,
    pub or_replace: bool,
    pub event: RuleEventFact,
    pub is_instead: bool,
    pub has_where: bool,
    pub is_do_nothing: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterRuleFact {
    pub name: String,
    pub table: QualifiedName,
    pub new_name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropRuleFact {
    pub name: String,
    pub table: QualifiedName,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateEventTriggerFact {
    pub name: String,
    pub event: String,
    pub function: QualifiedName,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterEventTriggerActionFact {
    Disable,
    Enable,
    EnableReplica,
    EnableAlways,
    OwnerTo(RoleFact),
    RenameTo(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterEventTriggerFact {
    pub name: String,
    pub action: AlterEventTriggerActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropEventTriggerFact {
    pub name: String,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterTriggerActionFact {
    RenameTo(String),
    DependsOnExtension(String),
    NoDependsOnExtension(String),
}
