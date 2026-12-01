use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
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
