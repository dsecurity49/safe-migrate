//! Typed AST facts for PostgreSQL extensibility DDL:
//! procedural languages, transforms, operators, operator classes/families,
//! collations, conversions, and text search objects.

use super::security::RoleFact;
use crate::_internal::ast::identifiers::QualifiedName;

// ── Languages ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateLanguageFact {
    pub name: String,
    pub or_replace: bool,
    pub trusted: bool,
    pub handler: Option<QualifiedName>,
    pub inline_handler: Option<QualifiedName>,
    pub validator: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterLanguageActionFact {
    RenameTo(String),
    OwnerTo(RoleFact),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterLanguageFact {
    pub name: String,
    pub action: AlterLanguageActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropLanguageFact {
    pub name: String,
    pub if_exists: bool,
    pub cascade: bool,
}

// ── Transforms ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateTransformFact {
    pub or_replace: bool,
    pub type_name: String,
    pub language: String,
    pub from_sql: Option<QualifiedName>,
    pub to_sql: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropTransformFact {
    pub type_name: String,
    pub language: String,
    pub if_exists: bool,
    pub cascade: bool,
}

// ── Operators, Operator Classes & Operator Families ───────────────────────

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OperatorSigFact {
    pub name: QualifiedName,
    pub left_type: Option<String>,
    pub right_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateOperatorFact {
    pub name: QualifiedName,
    pub left_type: Option<String>,
    pub right_type: Option<String>,
    pub procedure: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterOperatorActionFact {
    OwnerTo(RoleFact),
    SetSchema(String),
    SetOptions,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterOperatorFact {
    pub sig: OperatorSigFact,
    pub action: AlterOperatorActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropOperatorFact {
    pub sigs: Vec<OperatorSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateOperatorClassFact {
    pub name: QualifiedName,
    pub is_default: bool,
    pub data_type: String,
    pub method: String,
    pub family: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterOperatorClassActionFact {
    RenameTo(String),
    OwnerTo(RoleFact),
    SetSchema(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterOperatorClassFact {
    pub name: QualifiedName,
    pub method: String,
    pub action: AlterOperatorClassActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropOperatorClassFact {
    pub name: QualifiedName,
    pub method: String,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateOperatorFamilyFact {
    pub name: QualifiedName,
    pub method: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterOperatorFamilyActionFact {
    AddMembers,
    DropMembers,
    RenameTo(String),
    OwnerTo(RoleFact),
    SetSchema(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterOperatorFamilyFact {
    pub name: QualifiedName,
    pub method: String,
    pub action: AlterOperatorFamilyActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropOperatorFamilyFact {
    pub name: QualifiedName,
    pub method: String,
    pub if_exists: bool,
    pub cascade: bool,
}

// ── Collations ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateCollationFact {
    pub name: QualifiedName,
    pub if_not_exists: bool,
    pub from_collation: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterCollationActionFact {
    RefreshVersion,
    RenameTo(String),
    OwnerTo(RoleFact),
    SetSchema(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterCollationFact {
    pub name: QualifiedName,
    pub action: AlterCollationActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropCollationFact {
    pub names: Vec<QualifiedName>,
    pub if_exists: bool,
    pub cascade: bool,
}

// ── Conversions ───────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateConversionFact {
    pub name: QualifiedName,
    pub is_default: bool,
    pub source_encoding: String,
    pub dest_encoding: String,
    pub function: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterConversionActionFact {
    RenameTo(String),
    OwnerTo(RoleFact),
    SetSchema(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterConversionFact {
    pub name: QualifiedName,
    pub action: AlterConversionActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropConversionFact {
    pub name: QualifiedName,
    pub if_exists: bool,
    pub cascade: bool,
}

// ── Text Search Objects ───────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TextSearchObjectKind {
    Parser,
    Template,
    Dictionary,
    Configuration,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateTextSearchFact {
    pub kind: TextSearchObjectKind,
    pub name: QualifiedName,
    /// For Dictionary: TEMPLATE; for Configuration: PARSER or COPY source.
    pub template: Option<QualifiedName>,
    pub parser: Option<QualifiedName>,
    pub copy_from: Option<QualifiedName>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterTextSearchActionFact {
    RenameTo(String),
    OwnerTo(RoleFact),
    SetSchema(String),
    Options,
    AddMapping { dictionaries: Vec<QualifiedName> },
    AlterMapping { dictionaries: Vec<QualifiedName> },
    DropMapping,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterTextSearchFact {
    pub kind: TextSearchObjectKind,
    pub name: QualifiedName,
    pub action: AlterTextSearchActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropTextSearchFact {
    pub kind: TextSearchObjectKind,
    pub name: QualifiedName,
    pub if_exists: bool,
    pub cascade: bool,
}
