//! AST fact types for DML statements (`INSERT`, `UPDATE`, `DELETE`, `MERGE`) and data-modifying CTEs.
//!
//! Captures target tables, column assignments, `VALUES`/`SELECT` row arities, `OVERRIDING` clauses,
//! `ON CONFLICT` targets, and `WHERE` predicates so the state engine can validate DML against the
//! current schema and track non-empty tables.

use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::facts::RoutineRelationReferenceFact;
use crate::_internal::ast::identifiers::QualifiedName;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DmlKind {
    Insert,
    Update,
    Delete,
    Merge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DmlOverridingKind {
    SystemValue,
    UserValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DmlValueExprFact {
    Default,
    ExplicitNull,
    StringLiteral(String),
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DmlTargetColumnFact {
    pub name: String,
    pub has_sub_accessor: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DmlAssignmentFact {
    pub columns: Vec<DmlTargetColumnFact>,
    pub value_arity: Option<usize>,
    pub values: Vec<DmlValueExprFact>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DmlInsertSourceFact {
    DefaultValues,
    Values {
        row_widths: Vec<usize>,
        rows: Vec<Vec<DmlValueExprFact>>,
        has_star_expansion: bool,
    },
    Select {
        projection_width: Option<usize>,
        first_row_values: Option<Vec<DmlValueExprFact>>,
        definitely_empty: bool,
        source_relations: Vec<QualifiedName>,
        has_where: bool,
        where_expr_ir: Option<ExprIr>,
        limit: Option<u64>,
        has_grouping_or_distinct: bool,
    },
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DmlConflictTargetFact {
    None,
    OnConstraint(String),
    OnIndex {
        columns: Vec<String>,
        has_expression_items: bool,
        has_where_predicate: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum DmlConflictActionFact {
    DoNothing,
    DoSelect,
    DoUpdate {
        assignments: Vec<DmlAssignmentFact>,
        has_where: bool,
        where_is_const_false: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DmlOnConflictFact {
    pub target: DmlConflictTargetFact,
    pub action: DmlConflictActionFact,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DmlMergeActionFact {
    Update {
        assignments: Vec<DmlAssignmentFact>,
    },
    Delete,
    Insert {
        explicit_target_columns: Option<Vec<DmlTargetColumnFact>>,
        source: DmlInsertSourceFact,
        overriding: Option<DmlOverridingKind>,
    },
    DoNothing,
}

/// Complete AST-level summary of a single `INSERT`, `UPDATE`, `DELETE`, or `MERGE` statement.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DmlFact {
    pub kind: DmlKind,
    pub target: QualifiedName,
    pub only: bool,
    pub target_is_cte: bool,
    pub explicit_target_columns: Option<Vec<DmlTargetColumnFact>>,
    pub insert_source: Option<DmlInsertSourceFact>,
    pub overriding: Option<DmlOverridingKind>,
    pub on_conflict: Option<DmlOnConflictFact>,
    pub assignments: Vec<DmlAssignmentFact>,
    pub merge_actions: Vec<DmlMergeActionFact>,
    pub has_where: bool,
    pub where_is_const_false: bool,
    pub where_expr_ir: Option<ExprIr>,
    pub has_from_or_using: bool,
    pub predicate_target_columns: Vec<String>,
    pub referenced_relations: Vec<RoutineRelationReferenceFact>,
    pub multi_table_scope: bool,
    pub has_returning: bool,
    pub has_merge_not_matched_by_source: bool,
    pub has_nonzero_offset: bool,
    pub cte_dml_facts: Vec<DmlFact>,
}

/// AST summary of a `COPY table [(cols)] FROM/TO ...` or `COPY (query) TO ...` statement.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CopyFact {
    pub target: Option<QualifiedName>,
    pub columns: Vec<String>,
    pub is_from: bool,
    pub has_where: bool,
    pub is_query: bool,
    pub freeze: bool,
    pub format: Option<String>,
    pub on_error: Option<String>,
    pub reject_limit: Option<String>,
    pub header: Option<String>,
    pub force_array: bool,
    pub where_system_columns: Vec<String>,
    pub query_stmt: Vec<super::StatementFact>,
}

/// AST summary of a `CALL procedure_name(...)` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallFact {
    pub name: QualifiedName,
    pub arg_count: usize,
}

/// AST summary of an `EXPLAIN [ANALYZE] <stmt>` statement.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ExplainFact {
    pub is_analyze: bool,
    pub inner: Vec<super::StatementFact>,
}

/// AST summary of a `PREPARE name [(types)] AS <stmt>` statement.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PrepareFact {
    pub name: String,
    pub stmt: Vec<super::StatementFact>,
    pub query_relations: Vec<QualifiedName>,
    pub query_columns: Vec<RoutineRelationReferenceFact>,
}

/// AST summary of a `DEALLOCATE [PREPARE] { name | ALL }` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeallocateFact {
    pub name: Option<String>,
}
