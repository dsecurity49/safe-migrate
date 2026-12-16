//! AST fact types for functions, procedures, aggregates, and generic routine DDL,
//! including parameter signatures, options, and body dependency sets.

use super::*;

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
        is_default: bool,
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
