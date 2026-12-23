//! Typed AST statement facts for foreign-data wrapper DDL:
//! `FOREIGN DATA WRAPPER`, `SERVER`, `USER MAPPING`, `FOREIGN TABLE`, and `IMPORT FOREIGN SCHEMA`.

use super::{
    AlterTableActionFact, ColumnFact, FkFact, QualifiedName, RoleFact, TableConstraintFact,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateForeignDataWrapperFact {
    pub name: String,
    pub handler: Option<QualifiedName>,
    pub validator: Option<QualifiedName>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AlterForeignDataWrapperActionFact {
    Options {
        /// `Some(Some(fn_name))` = `HANDLER fn`, `Some(None)` = `NO HANDLER`, `None` = unchanged.
        handler: Option<Option<QualifiedName>>,
        /// `Some(Some(fn_name))` = `VALIDATOR fn`, `Some(None)` = `NO VALIDATOR`, `None` = unchanged.
        validator: Option<Option<QualifiedName>>,
    },
    RenameTo(String),
    OwnerTo(RoleFact),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlterForeignDataWrapperFact {
    pub name: String,
    pub action: AlterForeignDataWrapperActionFact,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropForeignDataWrapperFact {
    pub names: Vec<String>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateServerFact {
    pub name: String,
    pub fdw_name: String,
    pub if_not_exists: bool,
    pub server_type: Option<String>,
    pub server_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AlterServerActionFact {
    Version(Option<String>),
    Options,
    OwnerTo(RoleFact),
    RenameTo(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlterServerFact {
    pub name: String,
    pub actions: Vec<AlterServerActionFact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropServerFact {
    pub names: Vec<String>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UserMappingRoleFact {
    Public,
    Role(RoleFact),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateUserMappingFact {
    pub role: UserMappingRoleFact,
    pub server_name: String,
    pub if_not_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlterUserMappingFact {
    pub role: UserMappingRoleFact,
    pub server_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropUserMappingFact {
    pub role: UserMappingRoleFact,
    pub server_name: String,
    pub if_exists: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CreateForeignTableFact {
    pub name: QualifiedName,
    pub if_not_exists: bool,
    pub server_name: String,
    pub columns: Vec<ColumnFact>,
    pub foreign_keys: Vec<FkFact>,
    pub table_constraints: Vec<TableConstraintFact>,
    pub like_sources: Vec<super::LikeSourceFact>,
    pub inherits: Vec<QualifiedName>,
    pub partition_of: Option<QualifiedName>,
    pub partition_bound: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AlterForeignTableFact {
    pub name: QualifiedName,
    pub if_exists: bool,
    pub only: bool,
    pub actions: Vec<AlterTableActionFact>,
    pub has_unsupported_action: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropForeignTableFact {
    pub names: Vec<QualifiedName>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportForeignSchemaFact {
    pub remote_schema: String,
    pub server_name: String,
    pub local_schema: String,
    pub limit_to: Option<Vec<String>>,
    pub except: Option<Vec<String>>,
}
