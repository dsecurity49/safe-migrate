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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoutineRelationReferenceFact {
    pub relation: QualifiedName,
    pub column: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RoutineReturnExprFact {
    LiteralType(String),
    ExplicitCast(String),
    Column {
        relation: Option<QualifiedName>,
        column: String,
    },
    ParameterType(String),
    RoutineCall(QualifiedName),
    MultiColumn,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RoutineBodyDependenciesFact {
    pub relations: Vec<RoutineRelationReferenceFact>,
    pub routines: Vec<RoutineReferenceFact>,
    pub types: Vec<CastTypeReferenceFact>,
    pub unqualified_columns: Vec<String>,
    pub return_expr: Option<RoutineReturnExprFact>,
    pub has_syntax_error: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateFunctionFact {
    pub name: QualifiedName,
    pub or_replace: bool,
    pub params: Vec<ParamFact>,
    pub return_type: Option<RetTypeFact>,
    pub options: Vec<FuncOptionFact>,
    pub body_dependencies: RoutineBodyDependenciesFact,
    pub validation_dependencies: RoutineBodyDependenciesFact,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ParamFact {
    pub mode: ParamModeFact,
    pub name: Option<String>,
    pub ty: String,
    pub default: Option<ExprIr>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ParamModeFact {
    In,
    Out,
    InOut,
    Variadic,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum RetTypeFact {
    Table(Vec<ColumnFact>),
    /// A single type. `setof` is kept apart from the type name because
    /// PostgreSQL stores it in `pg_proc.proretset` and refuses a replacement
    /// that changes it.
    Scalar {
        ty: String,
        setof: bool,
    },
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum FuncOptionFact {
    Language(String),
    Volatility(VolatilityKind),
    Security(SecurityKind),
    Strict(StrictKind),
    Leakproof(bool),
    Parallel(String),
    Cost(Option<f64>),
    Rows(Option<f64>),
    Set {
        name: String,
        value: Option<String>,
        from_current_or_default: bool,
    },
    Reset(String),
    As {
        definition: Option<String>,
        obj_file: Option<String>,
        link_symbol: Option<String>,
    },
    Transform,
    Window,
    Support(Option<QualifiedName>),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum VolatilityKind {
    Immutable,
    Stable,
    Volatile,
}
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum SecurityKind {
    Invoker,
    Definer,
}
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum StrictKind {
    Strict,
    CalledOnNull,
    ReturnsNullOnNull,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterFunctionFact {
    pub name: QualifiedName,
    pub params: Vec<String>,
    pub action: AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterFunctionAction {
    Rename { from: String, to: String },
    OwnerChange(RoleFact),
    SchemaChange { new_schema: String },
    DependsOnExtension { extension: String },
    NoDependsOnExtension { extension: String },
    OptionsChange(Vec<FuncOptionFact>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropFunctionFact {
    pub signatures: Vec<FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FunctionSigFact {
    pub name: QualifiedName,
    pub params: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateProcedureFact {
    pub name: QualifiedName,
    pub or_replace: bool,
    pub params: Vec<ParamFact>,
    pub options: Vec<FuncOptionFact>,
    pub body_dependencies: RoutineBodyDependenciesFact,
    pub validation_dependencies: RoutineBodyDependenciesFact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterProcedureFact {
    pub name: QualifiedName,
    pub params: Vec<String>,
    pub action: AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropProcedureFact {
    pub signatures: Vec<FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateAggregateFact {
    pub name: QualifiedName,
    pub or_replace: bool,
    /// Every input parameter in declaration order: ordinary arguments first,
    /// then any `ORDER BY` arguments.
    pub params: Vec<ParamFact>,
    /// `pg_aggregate.aggkind`, decided by an `ORDER BY` clause and the
    /// `HYPOTHETICAL` attribute.
    pub kind: crate::_internal::model::aggregate::AggregateKind,
    /// `pg_aggregate.aggnumdirectargs`: how many of `params` are ordinary
    /// arguments rather than `ORDER BY` inputs.
    pub direct_count: usize,
    /// The `CREATE AGGREGATE` attribute list, which carries the transition
    /// functions, the state type, and the initial condition.
    pub definition: Vec<AggregateOptionFact>,
}

/// One `CREATE AGGREGATE` attribute, as the parser retained it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AggregateOptionFact {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterAggregateFact {
    pub name: QualifiedName,
    pub params: Vec<String>,
    pub action: AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropAggregateFact {
    pub signatures: Vec<FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterRoutineFact {
    pub name: QualifiedName,
    pub params: Vec<String>,
    pub action: AlterFunctionAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropRoutineFact {
    pub signatures: Vec<FunctionSigFact>,
    pub if_exists: bool,
    pub cascade: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreatePublicationFact {
    pub name: String,
    pub scope: PublicationScope,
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
    DropObjects(Vec<PublicationObjectFact>),
    SetOptions(Vec<AttributeFact>),
    OwnerChange(RoleFact),
    Rename { to: String },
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
pub(crate) enum ReindexTargetKindFact {
    Database,
    Schema,
    System,
    Table,
    Index,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CreateDatabaseFact {
    pub name: String,
    pub options: Vec<DatabaseOptionFact>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum DatabaseOptionFact {
    Owner(DatabaseOptionValue),
    Template(DatabaseOptionValue),
    Encoding(DatabaseOptionValue),
    Tablespace(DatabaseOptionValue),
    ConnectionLimit(DatabaseOptionValue),
    Named(String, DatabaseOptionValue),
    Unknown(DatabaseOptionValue),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum DatabaseOptionValue {
    Default,
    Literal(Option<String>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AlterDatabaseFact {
    pub name: QualifiedName,
    pub action: AlterDatabaseAction,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AlterDatabaseAction {
    Rename { to: String },
    OwnerChange(RoleFact),
    TablespaceChange { new_tablespace: String },
    SetConfigParam { param: String },
    ResetConfigParam { param: Option<String> },
    RefreshCollationVersion,
    OptionChanges(Vec<DatabaseOptionFact>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DropDatabaseFact {
    pub name: QualifiedName,
    pub if_exists: bool,
}
