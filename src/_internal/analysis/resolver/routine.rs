//! Name and signature resolution for functions, procedures, aggregates, casts, extended statistics, and `ANALYZE`.

use super::Resolver;
use crate::_internal::analysis::facts::{
    AlterAggregateFact, AlterFunctionFact, AlterProcedureFact, AlterRoutineFact,
    AlterStatisticsFact, AnalyzeFact, CastMethodFact, CreateAggregateFact, CreateCastFact,
    CreateFunctionFact, CreateProcedureFact, CreateStatisticsFact, DropAggregateFact, DropCastFact,
    DropFunctionFact, DropProcedureFact, DropRoutineFact, DropStatisticsFact, FunctionSigFact,
    RoutineBodyDependenciesFact, RoutineReturnExprFact,
};
use crate::_internal::analysis::mutations::{
    AlterAggregateMutation, AlterFunctionMutation, AlterProcedureMutation, AlterRoutineMutation,
    AlterStatisticsMutation, AnalyzeMutation, AnalyzeTargetMutation, CastMethodMutation,
    CreateAggregateMutation, CreateCastMutation, CreateFunctionMutation, CreateProcedureMutation,
    CreateStatisticsMutation, DropAggregateMutation, DropCastMutation, DropFunctionMutation,
    DropProcedureMutation, DropRoutineMutation, DropStatisticsMutation, Mutation,
    RoutineBodyDependencies, RoutineReturnExprMutation,
};
use crate::_internal::analysis::state::AnalysisState;

impl Resolver {
    /// Clones `state` with any routine-level `SET search_path` or `RESET search_path` options applied.
    ///
    /// PostgreSQL validates `LANGUAGE sql AS $$...$$` string bodies under the function's own
    /// proconfig `search_path` rather than the caller's session `search_path`.
    fn state_with_routine_options_search_path(
        options: &[crate::_internal::analysis::facts::FuncOptionFact],
        state: &AnalysisState,
    ) -> Option<AnalysisState> {
        let is_string_body = options.iter().any(|opt| {
            matches!(
                opt,
                crate::_internal::analysis::facts::FuncOptionFact::As { .. }
            )
        });
        if !is_string_body {
            return None;
        }
        let mut modified = None;
        for opt in options {
            match opt {
                crate::_internal::analysis::facts::FuncOptionFact::Set {
                    name,
                    value,
                    from_current_or_default,
                    is_default,
                } if name.eq_ignore_ascii_case("search_path") => {
                    let st = modified.get_or_insert_with(|| state.clone());
                    if *from_current_or_default {
                        if *is_default {
                            st.local.search_path_template =
                                st.local.default_search_path_template.clone();
                        } else {
                            // `SET search_path FROM CURRENT` freezes the caller's active search_path.
                            st.local.search_path_template =
                                state.local.search_path_template.clone();
                        }
                    } else if let Some(raw) = value {
                        let mut parts = Vec::new();
                        let mut start = 0usize;
                        let mut in_quotes = false;
                        let bytes = raw.as_bytes();
                        let mut i = 0usize;
                        while i < bytes.len() {
                            if bytes[i] == b'"' {
                                if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                                    i += 2;
                                    continue;
                                }
                                in_quotes = !in_quotes;
                            } else if bytes[i] == b',' && !in_quotes {
                                parts.push(&raw[start..i]);
                                start = i + 1;
                            }
                            i += 1;
                        }
                        parts.push(&raw[start..]);
                        let schemas: Vec<String> = parts
                            .into_iter()
                            .map(|part| {
                                let t = part.trim();
                                t.strip_prefix('"')
                                    .and_then(|s| s.strip_suffix('"'))
                                    .map(|s| s.replace("\"\"", "\""))
                                    .unwrap_or_else(|| {
                                        t.strip_prefix('\'')
                                            .and_then(|s| s.strip_suffix('\''))
                                            .unwrap_or(t)
                                            .to_ascii_lowercase()
                                    })
                            })
                            .filter(|s| !s.is_empty())
                            .collect();
                        st.local.search_path_template = schemas;
                    }
                    st.refresh_role_sensitive_search_path();
                }
                crate::_internal::analysis::facts::FuncOptionFact::Reset(target)
                    if target.eq_ignore_ascii_case("search_path")
                        || target.eq_ignore_ascii_case("all") =>
                {
                    let st = modified.get_or_insert_with(|| state.clone());
                    st.local.search_path_template = st.local.default_search_path_template.clone();
                    st.refresh_role_sensitive_search_path();
                }
                _ => {}
            }
        }
        modified
    }

    /// Resolves a `CREATE [OR REPLACE] FUNCTION` fact and its body/validation dependencies.
    pub(super) fn resolve_create_function(
        fact: &CreateFunctionFact,
        state: &AnalysisState,
    ) -> Mutation {
        let val_state = Self::state_with_routine_options_search_path(&fact.options, state);
        Mutation::CreateFunction(CreateFunctionMutation {
            id: Self::resolve_function_id(&fact.name, &fact.params, state),
            or_replace: fact.or_replace,
            params: fact.params.clone(),
            return_type: fact.return_type.clone(),
            options: fact.options.clone(),
            body_dependencies: Self::resolve_routine_body_dependencies(
                &fact.body_dependencies,
                state,
            ),
            validation_dependencies: Self::resolve_routine_body_dependencies(
                &fact.validation_dependencies,
                val_state.as_ref().unwrap_or(state),
            ),
        })
    }

    /// Resolves an `ALTER FUNCTION` fact, filtering out procedures when matching overloads.
    pub(super) fn resolve_alter_function(
        fact: &AlterFunctionFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterFunction(AlterFunctionMutation {
            id: Self::resolve_routine_lookup_name_filtered(
                &fact.name,
                &fact.params,
                state,
                |kind| {
                    !matches!(
                        kind,
                        crate::_internal::model::function::RoutineKind::Procedure
                    )
                },
            ),
            action: fact.action.clone(),
        })
    }

    /// Resolves a `DROP FUNCTION` fact and normalizes its target signatures.
    pub(super) fn resolve_drop_function(
        fact: &DropFunctionFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropFunction(DropFunctionMutation {
            signatures: Self::normalize_signatures_filtered(&fact.signatures, state, |kind| {
                !matches!(
                    kind,
                    crate::_internal::model::function::RoutineKind::Procedure
                )
            }),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    /// Resolves a `CREATE [OR REPLACE] PROCEDURE` fact and its body/validation dependencies.
    pub(super) fn resolve_create_procedure(
        fact: &CreateProcedureFact,
        state: &AnalysisState,
    ) -> Mutation {
        let val_state = Self::state_with_routine_options_search_path(&fact.options, state);
        Mutation::CreateProcedure(CreateProcedureMutation {
            id: Self::resolve_function_id(&fact.name, &fact.params, state),
            or_replace: fact.or_replace,
            params: fact.params.clone(),
            options: fact.options.clone(),
            body_dependencies: Self::resolve_routine_body_dependencies(
                &fact.body_dependencies,
                state,
            ),
            validation_dependencies: Self::resolve_routine_body_dependencies(
                &fact.validation_dependencies,
                val_state.as_ref().unwrap_or(state),
            ),
        })
    }

    /// Resolves an `ALTER PROCEDURE` fact, matching only procedure overloads.
    pub(super) fn resolve_alter_procedure(
        fact: &AlterProcedureFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterProcedure(AlterProcedureMutation {
            id: Self::resolve_routine_lookup_name_filtered(
                &fact.name,
                &fact.params,
                state,
                |kind| {
                    matches!(
                        kind,
                        crate::_internal::model::function::RoutineKind::Procedure
                    )
                },
            ),
            action: fact.action.clone(),
        })
    }

    /// Resolves a `DROP PROCEDURE` fact and normalizes its target signatures.
    pub(super) fn resolve_drop_procedure(
        fact: &DropProcedureFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropProcedure(DropProcedureMutation {
            signatures: Self::normalize_signatures_filtered(&fact.signatures, state, |kind| {
                matches!(
                    kind,
                    crate::_internal::model::function::RoutineKind::Procedure
                )
            }),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    /// Resolves a `CREATE [OR REPLACE] AGGREGATE` fact.
    pub(super) fn resolve_create_aggregate(
        fact: &CreateAggregateFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreateAggregate(CreateAggregateMutation {
            id: Self::resolve_function_id(&fact.name, &fact.params, state),
            or_replace: fact.or_replace,
            params: fact.params.clone(),
            kind: fact.kind,
            direct_count: fact.direct_count,
            definition: fact.definition.clone(),
        })
    }

    /// Resolves an `ALTER AGGREGATE` fact.
    pub(super) fn resolve_alter_aggregate(
        fact: &AlterAggregateFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterAggregate(AlterAggregateMutation {
            id: Self::resolve_routine_lookup_name_filtered(
                &fact.name,
                &fact.params,
                state,
                |kind| kind == crate::_internal::model::function::RoutineKind::Aggregate,
            ),
            action: fact.action.clone(),
        })
    }

    /// Resolves a `DROP AGGREGATE` fact.
    pub(super) fn resolve_drop_aggregate(
        fact: &DropAggregateFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropAggregate(DropAggregateMutation {
            signatures: Self::normalize_signatures_filtered(&fact.signatures, state, |kind| {
                kind == crate::_internal::model::function::RoutineKind::Aggregate
            }),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    /// Resolves an `ALTER ROUTINE` fact across aggregates, functions, and procedures.
    pub(super) fn resolve_alter_routine(
        fact: &AlterRoutineFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterRoutine(AlterRoutineMutation {
            id: Self::resolve_routine_lookup_name(&fact.name, &fact.params, state),
            action: fact.action.clone(),
        })
    }

    /// Resolves a `DROP ROUTINE` fact across aggregates, functions, and procedures.
    pub(super) fn resolve_drop_routine(fact: &DropRoutineFact, state: &AnalysisState) -> Mutation {
        Mutation::DropRoutine(DropRoutineMutation {
            signatures: Self::normalize_signatures(&fact.signatures, state),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    /// Resolves table, column, routine, cast-type, and return-expression references inside a routine body
    /// against `state`'s active `search_path`.
    fn resolve_routine_body_dependencies(
        deps: &RoutineBodyDependenciesFact,
        state: &AnalysisState,
    ) -> RoutineBodyDependencies {
        let relations = Self::resolve_view_column_dependencies(&deps.relations, state);
        let single_source = {
            let mut distinct_rels: Vec<&crate::_internal::ast::identifiers::ObjectId> = Vec::new();
            for r in &relations {
                if !distinct_rels.contains(&&r.relation) {
                    distinct_rels.push(&r.relation);
                }
            }
            (distinct_rels.len() == 1).then(|| distinct_rels[0].clone())
        };
        let return_expr = deps.return_expr.as_ref().map(|expr| match expr {
            RoutineReturnExprFact::LiteralType(ty) => {
                RoutineReturnExprMutation::LiteralType(ty.clone())
            }
            RoutineReturnExprFact::ExplicitCast(ty) => {
                RoutineReturnExprMutation::ExplicitCast(ty.clone())
            }
            RoutineReturnExprFact::Column { relation, column } => {
                let resolved_rel = relation
                    .as_ref()
                    .map(|r| Self::resolve_relation_lookup_name(r, state))
                    .or_else(|| single_source.clone());
                let resolved_col = if let Some(pos) = column
                    .strip_prefix("\0@")
                    .and_then(|s| s.parse::<usize>().ok())
                {
                    resolved_rel
                        .as_ref()
                        .and_then(|rel_id| state.relation_columns(rel_id))
                        .and_then(|cols| cols.get(pos))
                        .map_or_else(|| column.clone(), |c| c.name.clone())
                } else if let Some((off_s, name)) =
                    column.strip_prefix("\0>").and_then(|s| s.split_once(':'))
                    && let Ok(off) = off_s.parse::<usize>()
                {
                    resolved_rel
                        .as_ref()
                        .and_then(|rel_id| state.relation_columns(rel_id))
                        .and_then(|cols| cols.iter().skip(off).find(|c| c.name == name))
                        .map_or_else(|| format!("\0>hidden:{name}"), |c| c.name.clone())
                } else {
                    column.clone()
                };
                RoutineReturnExprMutation::Column {
                    relation: resolved_rel,
                    column: resolved_col,
                }
            }
            RoutineReturnExprFact::ParameterType(ty) => {
                RoutineReturnExprMutation::ParameterType(ty.clone())
            }
            RoutineReturnExprFact::RoutineCall(qname) => RoutineReturnExprMutation::RoutineCall(
                Self::resolve_routine_namespace_name(qname, state),
            ),
            RoutineReturnExprFact::MultiColumn => RoutineReturnExprMutation::MultiColumn,
        });
        RoutineBodyDependencies {
            relations,
            routines: Self::resolve_view_routines(&deps.routines, single_source.as_ref(), state),
            types: Self::resolve_cast_types(&deps.types, state),
            unqualified_columns: deps.unqualified_columns.clone(),
            return_expr,
            has_syntax_error: deps.has_syntax_error,
        }
    }

    /// Normalizes a list of routine signatures without filtering by routine kind.
    fn normalize_signatures(
        signatures: &[FunctionSigFact],
        state: &AnalysisState,
    ) -> Vec<FunctionSigFact> {
        Self::normalize_signatures_filtered(signatures, state, |_| true)
    }

    /// Normalizes a list of routine signatures, resolving omitted or unmarked parameter lists against
    /// visible overloads that satisfy `expected`.
    fn normalize_signatures_filtered(
        signatures: &[FunctionSigFact],
        state: &AnalysisState,
        expected: fn(crate::_internal::model::function::RoutineKind) -> bool,
    ) -> Vec<FunctionSigFact> {
        signatures
            .iter()
            .cloned()
            .map(|mut signature| {
                let is_omitted = signature.params.len() == 1 && signature.params[0] == "\0omitted";
                let all_unmarked = !signature.params.is_empty()
                    && signature
                        .params
                        .iter()
                        .all(|p| p.starts_with("\0unmarked:"));
                if is_omitted || all_unmarked {
                    let resolved = Self::resolve_routine_lookup_name_filtered(
                        &signature.name,
                        &signature.params,
                        state,
                        expected,
                    );
                    if resolved.name.ends_with("(\0ambiguous)") {
                        signature.params = vec!["\0ambiguous".to_string()];
                    } else if resolved.name.ends_with("(\0not_found)") {
                        signature.params = vec!["\0not_found".to_string()];
                    } else if let Some(
                        crate::_internal::model::function::FunctionOverlay::Present(st),
                    ) = state.local.functions.get(&resolved)
                    {
                        signature.params = st.signature_arg_identities();
                    } else if is_omitted {
                        signature.params = Vec::new();
                    } else {
                        signature.params = signature
                            .params
                            .into_iter()
                            .map(|param| {
                                let raw = param.strip_prefix("\0unmarked:").unwrap_or(&param);
                                Self::routine_arg_identity(raw, state)
                            })
                            .collect();
                    }
                } else {
                    signature.params = signature
                        .params
                        .into_iter()
                        .map(|param| {
                            let raw = param.strip_prefix("\0unmarked:").unwrap_or(&param);
                            Self::routine_arg_identity(raw, state)
                        })
                        .collect();
                }
                signature
            })
            .collect()
    }
    /// Resolves a `CREATE CAST` fact, normalizing its source/target type identities and implementation function.
    pub(super) fn resolve_create_cast(fact: &CreateCastFact, state: &AnalysisState) -> Mutation {
        let method = match &fact.method {
            CastMethodFact::WithoutFunction => CastMethodMutation::WithoutFunction,
            CastMethodFact::WithInout => CastMethodMutation::WithInout,
            CastMethodFact::WithFunction { sig, .. } => CastMethodMutation::WithFunction(
                Self::resolve_routine_lookup_name(&sig.name, &sig.params, state),
            ),
        };
        Mutation::CreateCast(CreateCastMutation {
            source_type: Self::resolve_cast_type_identity(&fact.source_type, state),
            target_type: Self::resolve_cast_type_identity(&fact.target_type, state),
            method,
            context: fact.context,
        })
    }

    /// Resolves a `DROP CAST` fact.
    pub(super) fn resolve_drop_cast(fact: &DropCastFact, state: &AnalysisState) -> Mutation {
        Mutation::DropCast(DropCastMutation {
            source_type: Self::resolve_cast_type_identity(&fact.source_type, state),
            target_type: Self::resolve_cast_type_identity(&fact.target_type, state),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    /// Resolves a `CREATE STATISTICS` fact, binding its target table and any routines or types used in expressions.
    pub(super) fn resolve_create_statistics(
        fact: &CreateStatisticsFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreateStatistics(CreateStatisticsMutation {
            id: fact
                .name
                .as_ref()
                .map(|name| Self::resolve_creation_name(name, state)),
            if_not_exists: fact.if_not_exists,
            kinds: fact.kinds.clone(),
            columns: fact.columns.clone(),
            name_elements: fact.name_elements.clone(),
            expression_columns: fact.expression_columns.clone(),
            expressions: fact.expressions.clone(),
            expression_count: fact.expression_count,
            expressions_sql: fact.expressions_sql.clone(),
            expression_routines: Self::resolve_view_routines(
                &fact.expression_routines,
                Some(&Self::resolve_relation_lookup_name(&fact.table, state)),
                state,
            ),
            expression_types: Self::resolve_cast_types(&fact.expression_types, state),
            expression_result_types: Self::resolve_cast_types(&fact.expression_result_types, state),
            table: Self::resolve_relation_lookup_name(&fact.table, state),
        })
    }

    /// Resolves an `ALTER STATISTICS` fact.
    pub(super) fn resolve_alter_statistics(
        fact: &AlterStatisticsFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterStatistics(AlterStatisticsMutation {
            id: Self::resolve_statistics_lookup_name(&fact.name, state),
            if_exists: fact.if_exists,
            action: fact.action.clone(),
        })
    }

    /// Resolves a `DROP STATISTICS` fact.
    pub(super) fn resolve_drop_statistics(
        fact: &DropStatisticsFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropStatistics(DropStatisticsMutation {
            ids: fact
                .names
                .iter()
                .map(|name| Self::resolve_statistics_lookup_name(name, state))
                .collect(),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    /// Resolves an `ANALYZE` fact and its target relations.
    pub(super) fn resolve_analyze(fact: &AnalyzeFact, state: &AnalysisState) -> Mutation {
        Mutation::Analyze(AnalyzeMutation {
            options: fact.options.clone(),
            targets: fact
                .targets
                .iter()
                .map(|t| AnalyzeTargetMutation {
                    table_id: Self::resolve_relation_lookup_name(&t.relation, state),
                    is_unqualified: t.relation.schema.is_none(),
                    columns: t.columns.clone(),
                    only: t.only,
                })
                .collect(),
        })
    }
}
