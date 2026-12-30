//! AST fact types for logical replication publications and subscriptions.

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreatePublicationFact {
    pub name: String,
    pub scope: PublicationScope,
    pub all_sequences: bool,
    pub params: Vec<AttributeFact>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum PublicationScope {
    AllTables { except: Vec<String> },
    Explicit(Vec<PublicationObjectFact>),
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum PublicationObjectFact {
    Table {
        name: QualifiedName,
        only: bool,
        include_partitions: bool,
        columns: Option<Vec<String>>,
        row_filter: Option<PublicationRowFilter>,
    },
    SchemaTables {
        schema: String,
        row_filter: Option<PublicationRowFilter>,
    },
    CurrentSchemaShorthand,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum PublicationRowFilter {
    Parsed(ExprIr),
    CatalogSql(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterPublicationFact {
    pub name: String,
    pub action: AlterPublicationActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterPublicationActionFact {
    AddObjects(Vec<PublicationObjectFact>),
    SetObjects(PublicationScope),
    SetAll {
        all_tables: bool,
        except: Vec<String>,
        all_sequences: bool,
    },
    DropObjects(Vec<PublicationObjectFact>),
    SetOptions(Vec<AttributeFact>),
    OwnerChange(RoleFact),
    Rename {
        to: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropPublicationFact {
    pub names: Vec<String>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateSubscriptionFact {
    pub name: Option<String>,
    pub connection: ConnectionTarget,
    pub publications: Vec<String>,
    pub params: Option<Vec<AttributeFact>>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ConnectionTarget {
    Literal(Option<String>),
    Server(Option<String>),
    /// A synchronized subscription exists, but its connection string is never
    /// read from PostgreSQL or written to the cache.
    Redacted,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterSubscriptionFact {
    pub name: String,
    pub action: AlterSubscriptionActionFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SubscriptionPublicationMode {
    Set,
    Add,
    Drop,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterSubscriptionActionFact {
    SetConnection(ConnectionTarget),
    Publications {
        mode: SubscriptionPublicationMode,
        publications: Vec<String>,
        params: Vec<AttributeFact>,
    },
    RefreshPublication(Vec<AttributeFact>),
    RefreshSequences,
    SetEnabled(bool),
    SetOptions(Vec<AttributeFact>),
    SetServer(Option<String>),
    Skip(Vec<AttributeFact>),
    OwnerChange(RoleFact),
    Rename {
        to: String,
    },
}

impl AlterSubscriptionActionFact {
    /// The subscription options this action carries, whichever form it takes.
    /// Every one of them is gated on name and server version alike.
    pub(crate) fn params(&self) -> Option<&[AttributeFact]> {
        match self {
            Self::Publications { params, .. }
            | Self::RefreshPublication(params)
            | Self::SetOptions(params)
            | Self::Skip(params) => Some(params),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropSubscriptionFact {
    pub name: String,
    pub if_exists: bool,
}
