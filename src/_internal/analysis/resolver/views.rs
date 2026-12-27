//! Resolution for views and materialized views (`CREATE/ALTER/REFRESH [MATERIALIZED] VIEW`).
//!
//! Infers view output column types from single-source projections, settles view auto-updatability
//! by checking whether unqualified aggregate-named calls resolve to aggregates or scalar functions,
//! and resolves table, column, routine, and cast-type dependencies.

use super::Resolver;
use crate::_internal::analysis::facts::ViewUpdatabilityFact;
use crate::_internal::analysis::facts::{
    AggregateArgumentFact, AggregateCandidateFact, AggregateReferenceFact, AggregateScopeFact,
    AlterMaterializedViewActionFact, AlterViewAction, SelectOutputFact,
};
use crate::_internal::analysis::mutations::{
    AlterViewFamily, CreateMaterializedView, CreateView, Mutation, OpaqueMutation,
    RefreshMaterializedViewMutation, ReloptionTarget, Rename, ViewColumn, ViewRoutine,
};
use crate::_internal::analysis::state::{AggregateCallArgument, AnalysisState, RelationOverlay};
use crate::_internal::ast::identifiers::{ObjectId, QualifiedName};
use crate::_internal::model::data_type::ParsedDataType;
use crate::_internal::model::relation::RelationKind;

enum AggregateCorrelation {
    Outer,
    Local,
    Unknown,
}
use crate::_internal::model::relation::ViewUpdatabilityReason;

impl Resolver {
    /// Resolves a `CREATE [OR REPLACE] VIEW` fact, including output column types, simple-updatability
    /// verdict, and dependencies on tables, columns, routines, and cast types.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_view(
        name: &QualifiedName,
        or_replace: bool,
        depends_on: &[QualifiedName],
        column_list: &[String],
        options: &[crate::_internal::analysis::facts::AttributeFact],
        updatability: crate::_internal::analysis::facts::ViewUpdatabilityFact,
        updatability_without_aggregates: crate::_internal::analysis::facts::ViewUpdatabilityFact,
        aggregate_candidates: &[AggregateCandidateFact],
        select_outputs: &[SelectOutputFact],
        projection_complete: bool,
        select_source: Option<&QualifiedName>,
        select_source_name: Option<&str>,
        routines: &[crate::_internal::analysis::facts::RoutineReferenceFact],
        cast_types: &[crate::_internal::analysis::facts::CastTypeReferenceFact],
        column_dependencies: &[crate::_internal::analysis::facts::RoutineRelationReferenceFact],
        state: &AnalysisState,
    ) -> Mutation {
        let source = select_source.map(|source| Self::resolve_relation_lookup_name(source, state));
        let columns = Self::resolve_view_columns(select_outputs, source.as_ref(), state);
        // A view over a materialized view is not auto-updatable, which is the
        // one catalog fact the syntactic analysis cannot see. It disqualifies
        // both readings of the query, so it applies before the aggregates.
        let over_matview = matches!(
            source.as_ref().and_then(|id| state.local.relations.get(id)),
            Some(RelationOverlay::Present(relation))
                if relation.kind == RelationKind::MaterializedView
        );
        let downgrade = |verdict| {
            if over_matview && matches!(verdict, ViewUpdatabilityFact::Updatable) {
                ViewUpdatabilityFact::NotUpdatable(ViewUpdatabilityReason::SingleRelation)
            } else {
                verdict
            }
        };
        let (updatability, invalid_aggregate) = match Self::resolve_view_aggregates(
            downgrade(updatability),
            downgrade(updatability_without_aggregates),
            aggregate_candidates,
            source.as_ref(),
            select_source_name,
            state,
        ) {
            Ok(updatability) => (updatability, None),
            Err(message) => (
                crate::_internal::analysis::facts::ViewUpdatabilityFact::Unknown,
                Some(message),
            ),
        };
        Mutation::CreateView(CreateView {
            id: Self::resolve_creation_name(name, state),
            or_replace,
            depends_on: depends_on
                .iter()
                .map(|dependency| Self::resolve_relation_lookup_name(dependency, state))
                .collect(),
            columns,
            column_list: column_list.to_vec(),
            projection_complete,
            options: options.to_vec(),
            updatability,
            invalid_aggregate,
            routines: Self::resolve_view_routines(routines, source.as_ref(), state),
            cast_types: Self::resolve_cast_types(cast_types, state),
            column_dependencies: Self::resolve_view_column_dependencies(column_dependencies, state),
        })
    }

    /// Settle each unqualified aggregate-named call against the routine
    /// search path: a settled aggregate keeps the reading that counts them, a
    /// settled shadow is ignored, and anything unplaceable taints the verdict.
    fn resolve_view_aggregates(
        with_aggregates: ViewUpdatabilityFact,
        without_aggregates: ViewUpdatabilityFact,
        candidates: &[AggregateCandidateFact],
        source: Option<&ObjectId>,
        source_name: Option<&str>,
        state: &AnalysisState,
    ) -> Result<ViewUpdatabilityFact, String> {
        use crate::_internal::analysis::state::AggregateCandidateResolution as Resolution;
        let mut uncertain = false;
        for candidate in candidates {
            if candidate.nested {
                match Self::aggregate_correlation(candidate, source, source_name, state) {
                    AggregateCorrelation::Local => continue,
                    AggregateCorrelation::Unknown => {
                        uncertain = true;
                        continue;
                    }
                    AggregateCorrelation::Outer => {}
                }
            }
            let arguments =
                Self::aggregate_call_arguments(&candidate.arguments, source, source_name, state);
            let within_group =
                Self::aggregate_call_arguments(&candidate.within_group, source, source_name, state);
            match state.resolve_aggregate_candidate(
                &candidate.name,
                &arguments,
                &within_group,
                candidate.aggregate_only_clause
                    == Some(
                        crate::_internal::analysis::facts::AggregateOnlyClauseFact::WithinGroup,
                    ),
                candidate.explicit,
            ) {
                Resolution::Aggregate => return Ok(with_aggregates),
                Resolution::Scalar if candidate.requires_aggregate() => {
                    return Err(candidate.invalid_call_message());
                }
                Resolution::Scalar => {}
                Resolution::Invalid(message) => return Err(message),
                Resolution::Uncertain => uncertain = true,
            }
        }
        if uncertain {
            match without_aggregates {
                // A scalar call leaves the view updatable, but the shadowing
                // routine is unsettled; only that reading becomes unknown.
                ViewUpdatabilityFact::Updatable => Ok(ViewUpdatabilityFact::Unknown),
                // A refusal that does not depend on the call survives.
                other => Ok(other),
            }
        } else {
            Ok(without_aggregates)
        }
    }

    fn aggregate_call_arguments(
        arguments: &[AggregateArgumentFact],
        source: Option<&ObjectId>,
        source_name: Option<&str>,
        state: &AnalysisState,
    ) -> Vec<AggregateCallArgument> {
        arguments
            .iter()
            .map(|argument| {
                let mut variadic = false;
                let mut argument = argument;
                while let AggregateArgumentFact::Variadic(inner) = argument {
                    variadic = true;
                    argument = inner.as_ref();
                }
                let (type_name, type_id) =
                    match Self::aggregate_argument_type(argument, source, source_name, state) {
                        Some((type_name, type_id)) => (Some(type_name), type_id),
                        None => (None, None),
                    };
                AggregateCallArgument {
                    type_name,
                    type_id,
                    variadic,
                }
            })
            .collect()
    }

    /// Classifies an aggregate call as local, outer, or unknown by combining
    /// its references; a subquery is never proven local.
    fn aggregate_correlation(
        candidate: &AggregateCandidateFact,
        source: Option<&ObjectId>,
        source_name: Option<&str>,
        state: &AnalysisState,
    ) -> AggregateCorrelation {
        if candidate.contains_subquery {
            return AggregateCorrelation::Unknown;
        }
        if candidate.references.is_empty() {
            return AggregateCorrelation::Local;
        }
        let mut unknown = false;
        for reference in &candidate.references {
            match Self::reference_correlation(
                reference,
                &candidate.scopes,
                source,
                source_name,
                state,
            ) {
                AggregateCorrelation::Outer => return AggregateCorrelation::Outer,
                AggregateCorrelation::Unknown => unknown = true,
                AggregateCorrelation::Local => {}
            }
        }
        if unknown {
            AggregateCorrelation::Unknown
        } else {
            AggregateCorrelation::Local
        }
    }

    /// Resolves one aggregate reference against the query scopes: aliases in
    /// scope are local, source columns are outer, incomplete metadata is unknown.
    fn reference_correlation(
        reference: &AggregateReferenceFact,
        scopes: &[AggregateScopeFact],
        source: Option<&ObjectId>,
        source_name: Option<&str>,
        state: &AnalysisState,
    ) -> AggregateCorrelation {
        if let Some(qualifier) = &reference.qualifier {
            for scope in scopes {
                if scope
                    .bindings
                    .iter()
                    .any(|binding| &binding.alias == qualifier)
                {
                    return AggregateCorrelation::Local;
                }
            }
            if source_name != Some(qualifier.as_str()) {
                // A composite column can also be written as `p.field`; if `p`
                // is not a source column this belongs to another relation.
                return Self::source_reference(source, qualifier, state);
            }
            return Self::source_reference(source, &reference.name, state);
        }

        for scope in scopes {
            let mut scope_unknown = scope.unknown;
            for binding in &scope.bindings {
                let Some(relation) = &binding.relation else {
                    scope_unknown = true;
                    continue;
                };
                let id = Self::resolve_relation_lookup_name(relation, state);
                match state.relation_columns(&id) {
                    Some(columns) if state.relation_columns_complete(&id) => {
                        if columns.iter().any(|column| column.name == reference.name) {
                            return AggregateCorrelation::Local;
                        }
                    }
                    _ => scope_unknown = true,
                }
            }
            if scope_unknown {
                return AggregateCorrelation::Unknown;
            }
        }
        Self::source_reference(source, &reference.name, state)
    }

    fn source_reference(
        source: Option<&ObjectId>,
        name: &str,
        state: &AnalysisState,
    ) -> AggregateCorrelation {
        let Some(source) = source else {
            return AggregateCorrelation::Local;
        };
        if !state.relation_columns_complete(source) {
            return AggregateCorrelation::Unknown;
        }
        match state.relation_columns(source) {
            Some(columns) if columns.iter().any(|column| column.name == name) => {
                AggregateCorrelation::Outer
            }
            Some(_) => AggregateCorrelation::Local,
            None => AggregateCorrelation::Unknown,
        }
    }

    /// The type an aggregate argument has on the view's single base relation,
    /// following source-qualified and composite fields.
    fn aggregate_argument_type(
        argument: &AggregateArgumentFact,
        source: Option<&ObjectId>,
        source_name: Option<&str>,
        state: &AnalysisState,
    ) -> Option<(String, Option<ObjectId>)> {
        use AggregateArgumentFact as Argument;
        match argument {
            Argument::Column(column) => Self::source_column_type(source, column, state),
            Argument::Field { base, field } => {
                if let Argument::Column(name) = base.as_ref()
                    && source_name == Some(name.as_str())
                {
                    return Self::source_column_type(source, field, state);
                }
                let (base_type, _) =
                    Self::aggregate_argument_type(base, source, source_name, state)?;
                state.composite_field_type(&base_type, field)
            }
            Argument::Typed(typed) => Some((typed.clone(), state.resolve_type_reference(typed))),
            Argument::Variadic(inner) => {
                Self::aggregate_argument_type(inner, source, source_name, state)
            }
            Argument::Unknown => None,
        }
    }

    /// The type a column-reference argument has on the view's single base
    /// relation; an argument from anywhere else stays untyped. Domains keep
    /// their identity here because exact-match resolution prefers them over
    /// their base type.
    fn source_column_type(
        source: Option<&ObjectId>,
        column: &str,
        state: &AnalysisState,
    ) -> Option<(String, Option<ObjectId>)> {
        state
            .relation_columns(source?)?
            .iter()
            .find(|entry| entry.name == column)
            .and_then(|entry| {
                entry
                    .data_type
                    .clone()
                    .map(|data_type| (data_type, entry.type_id.clone()))
            })
    }

    /// Project a view's output list, taking types from the source relation
    /// where the output is a plain column reference.
    ///
    /// Types are normalised the way `format_type` reports them, so a view
    /// created from DDL matches the same view synchronized from the catalog.
    fn resolve_view_columns(
        select_outputs: &[SelectOutputFact],
        source: Option<&ObjectId>,
        state: &AnalysisState,
    ) -> Vec<ViewColumn> {
        let source_columns = source
            .and_then(|id| state.relation_column_types(id))
            .unwrap_or_default();
        let find = |source_name: &str| {
            source_columns
                .iter()
                .find(|(name, _)| name == source_name)
                .and_then(|(_, data_type)| data_type.as_deref())
        };
        let view_column = |output_name: String, declared: Option<&str>| ViewColumn {
            name: output_name,
            // `format_type` spelling, typmod included, so a view built from
            // DDL carries the same string the catalog reports.
            data_type: declared
                .map(|declared| ParsedDataType::parse(declared, state.builtin_types()).to_string()),
            type_modifier: declared.and_then(|declared| {
                ParsedDataType::parse(declared, state.builtin_types()).atttypmod()
            }),
        };

        let mut columns = Vec::new();
        for output in select_outputs {
            match output {
                SelectOutputFact::AllColumns => columns.extend(
                    source_columns
                        .iter()
                        .map(|(name, data_type)| view_column(name.clone(), data_type.as_deref())),
                ),
                SelectOutputFact::Column {
                    source_name,
                    output_name,
                } => columns.push(view_column(output_name.clone(), find(source_name))),
                SelectOutputFact::Typed {
                    output_name,
                    declared_type,
                } => columns.push(view_column(output_name.clone(), declared_type.as_deref())),
            }
        }
        columns
    }

    /// The routines a view calls, as identities the drop path can match.
    ///
    /// A call whose arguments are all plain column references of the source
    /// resolves to the exact routine identity. Any other call falls back to the
    /// lone routine of that name when the modeled universe holds one; only a
    /// call that is still ambiguous keeps just the qualified name.
    pub(crate) fn resolve_view_routines(
        routines: &[crate::_internal::analysis::facts::RoutineReferenceFact],
        source: Option<&ObjectId>,
        state: &AnalysisState,
    ) -> Vec<ViewRoutine> {
        let source_columns = source
            .and_then(|id| state.relation_column_types(id))
            .unwrap_or_default();
        routines
            .iter()
            .map(|reference| {
                let name = Self::resolve_routine_namespace_name(&reference.name, state);
                let signature = reference.argument_types.as_ref().and_then(|arguments| {
                    arguments
                        .iter()
                        .map(|argument| {
                            source_columns
                                .iter()
                                .find(|(column, _)| column == argument)
                                .and_then(|(_, data_type)| data_type.clone())
                        })
                        .collect::<Option<Vec<String>>>()
                });
                ViewRoutine {
                    name: name.clone(),
                    aggregate_only_clause: reference.aggregate_only_clause,
                    signature: signature
                        .map(|arguments| {
                            ObjectId::new(
                                name.schema.clone(),
                                format!(
                                    "{}({})",
                                    name.name,
                                    arguments
                                        .iter()
                                        .map(|argument| {
                                            Resolver::normalize_function_arg_type(
                                                argument,
                                                state.builtin_types(),
                                            )
                                            .render()
                                        })
                                        .collect::<Vec<_>>()
                                        .join(",")
                                ),
                            )
                        })
                        .or_else(|| {
                            // The argument types did not resolve, but a lone routine
                            // of this name is still the one PostgreSQL picked if its
                            // parameter arity can accept the call.
                            let arity_compatible = |candidate: &ObjectId| -> bool {
                                let Some(call_argc) = reference
                                    .arg_count
                                    .or_else(|| reference.argument_types.as_ref().map(Vec::len))
                                else {
                                    return true;
                                };
                                let Some(crate::_internal::model::function::FunctionOverlay::Present(func)) =
                                    state.local.functions.get(candidate)
                                else {
                                    return true;
                                };
                                let min_args = func
                                    .arg_types
                                    .len()
                                    .saturating_sub(func.default_count as usize);
                                let has_variadic = func.parameters.iter().any(|p| {
                                    p.mode == crate::_internal::model::function::ParameterMode::Variadic
                                });
                                call_argc >= min_args
                                    && (has_variadic || call_argc <= func.arg_types.len())
                            };
                            let same_schema: Vec<_> =
                                state.routine_overloads_under(&name).cloned().collect();
                            if same_schema.len() == 1 {
                                arity_compatible(&same_schema[0]).then(|| same_schema[0].clone())
                            } else if name.inferred_schema {
                                state
                                    .unique_routine_named(&ObjectId::new(
                                        name.schema.clone(),
                                        name.name.clone(),
                                    ))
                                    .filter(arity_compatible)
                            } else {
                                None
                            }
                        }),
                }
            })
            .collect()
    }

    /// Resolves relation and column references collected from a view or routine query against the active
    /// `search_path`, expanding `SELECT *` and positional/guarded column markers against known table columns.
    pub(super) fn resolve_view_column_dependencies(
        deps: &[crate::_internal::analysis::facts::RoutineRelationReferenceFact],
        state: &AnalysisState,
    ) -> Vec<crate::_internal::analysis::mutations::RoutineRelationDependency> {
        let mut resolved = Vec::new();
        for dep in deps {
            let rel_id = Self::resolve_relation_lookup_name(&dep.relation, state);
            if dep.column.as_deref() == Some("\0*") {
                if let Some(cols) = state.relation_columns(&rel_id)
                    && !cols.is_empty()
                {
                    for col in cols {
                        let item =
                            crate::_internal::analysis::mutations::RoutineRelationDependency {
                                relation: rel_id.clone(),
                                column: Some(col.name.clone()),
                            };
                        if !resolved.contains(&item) {
                            resolved.push(item);
                        }
                    }
                    continue;
                }
                let item = crate::_internal::analysis::mutations::RoutineRelationDependency {
                    relation: rel_id,
                    column: None,
                };
                if !resolved.contains(&item) {
                    resolved.push(item);
                }
                continue;
            }
            if let Some(guarded) = dep.column.as_deref().and_then(|c| c.strip_prefix("\0?^")) {
                let (shadows_raw, candidate_raw) = guarded.split_once('|').unwrap_or(("", guarded));
                let mut shadowed = false;
                let mut shadow_incomplete = false;
                for sh in shadows_raw.split(';').filter(|s| !s.is_empty()) {
                    let sh_qname = match sh.split_once('.') {
                        Some((sc, nm)) => QualifiedName::new(
                            Some(crate::_internal::ast::identifiers::Ident::new(sc, true)),
                            crate::_internal::ast::identifiers::Ident::new(nm, true),
                        ),
                        None => QualifiedName::new(
                            None,
                            crate::_internal::ast::identifiers::Ident::new(sh, true),
                        ),
                    };
                    let sh_id = Self::resolve_relation_lookup_name(&sh_qname, state);
                    if state.relation_columns_complete(&sh_id)
                        && let Some(sh_cols) = state.relation_columns(&sh_id)
                    {
                        if sh_cols.iter().any(|c| c.name == candidate_raw) {
                            shadowed = true;
                            break;
                        }
                    } else {
                        shadow_incomplete = true;
                    }
                }
                if shadowed {
                    continue;
                }
                if !shadow_incomplete
                    && state.relation_columns_complete(&rel_id)
                    && let Some(cols) = state.relation_columns(&rel_id)
                {
                    let matched = if let Some(pos_str) = candidate_raw.strip_prefix("\0@") {
                        pos_str
                            .parse::<usize>()
                            .ok()
                            .and_then(|pos| cols.get(pos))
                            .map(|c| c.name.clone())
                    } else if let Some(offset_rest) = candidate_raw.strip_prefix("\0>") {
                        offset_rest.split_once(':').and_then(|(off_s, name)| {
                            let off = off_s.parse::<usize>().ok()?;
                            cols.iter()
                                .skip(off)
                                .find(|c| c.name == name)
                                .map(|c| c.name.clone())
                        })
                    } else {
                        cols.iter()
                            .find(|c| c.name == candidate_raw)
                            .map(|c| c.name.clone())
                    };
                    if let Some(col_name) = matched {
                        let item =
                            crate::_internal::analysis::mutations::RoutineRelationDependency {
                                relation: rel_id,
                                column: Some(col_name),
                            };
                        if !resolved.contains(&item) {
                            resolved.push(item);
                        }
                    }
                } else {
                    let item = crate::_internal::analysis::mutations::RoutineRelationDependency {
                        relation: rel_id,
                        column: None,
                    };
                    if !resolved.contains(&item) {
                        resolved.push(item);
                    }
                }
                continue;
            }
            if let Some(candidate_raw) = dep.column.as_deref().and_then(|c| c.strip_prefix("\0?*"))
            {
                if state.relation_columns_complete(&rel_id)
                    && let Some(cols) = state.relation_columns(&rel_id)
                {
                    let matched = if let Some(pos_str) = candidate_raw.strip_prefix("\0@") {
                        pos_str
                            .parse::<usize>()
                            .ok()
                            .and_then(|pos| cols.get(pos))
                            .map(|c| c.name.clone())
                    } else if let Some(offset_rest) = candidate_raw.strip_prefix("\0>") {
                        offset_rest.split_once(':').and_then(|(off_s, name)| {
                            let off = off_s.parse::<usize>().ok()?;
                            cols.iter()
                                .skip(off)
                                .find(|c| c.name == name)
                                .map(|c| c.name.clone())
                        })
                    } else {
                        cols.iter()
                            .find(|c| c.name == candidate_raw)
                            .map(|c| c.name.clone())
                    };
                    if let Some(col_name) = matched {
                        let item =
                            crate::_internal::analysis::mutations::RoutineRelationDependency {
                                relation: rel_id,
                                column: Some(col_name),
                            };
                        if !resolved.contains(&item) {
                            resolved.push(item);
                        }
                    }
                } else {
                    let item = crate::_internal::analysis::mutations::RoutineRelationDependency {
                        relation: rel_id,
                        column: None,
                    };
                    if !resolved.contains(&item) {
                        resolved.push(item);
                    }
                }
                continue;
            }
            if let Some(candidate_raw) = dep.column.as_deref().and_then(|c| c.strip_prefix("\0?~"))
            {
                if state.relation_columns_complete(&rel_id)
                    && let Some(cols) = state.relation_columns(&rel_id)
                {
                    let matched = if let Some(pos_str) = candidate_raw.strip_prefix("\0@") {
                        pos_str
                            .parse::<usize>()
                            .ok()
                            .and_then(|pos| cols.get(pos))
                            .map(|c| c.name.clone())
                    } else if let Some(offset_rest) = candidate_raw.strip_prefix("\0>") {
                        offset_rest.split_once(':').and_then(|(off_s, name)| {
                            let off = off_s.parse::<usize>().ok()?;
                            cols.iter()
                                .skip(off)
                                .find(|c| c.name == name)
                                .map(|c| c.name.clone())
                        })
                    } else {
                        cols.iter()
                            .find(|c| c.name == candidate_raw)
                            .map(|c| c.name.clone())
                    };
                    if let Some(col_name) = matched {
                        let item =
                            crate::_internal::analysis::mutations::RoutineRelationDependency {
                                relation: rel_id,
                                column: Some(col_name),
                            };
                        if !resolved.contains(&item) {
                            resolved.push(item);
                        }
                    }
                } else if !candidate_raw.starts_with("\0@") && !candidate_raw.starts_with("\0>") {
                    let item = crate::_internal::analysis::mutations::RoutineRelationDependency {
                        relation: rel_id,
                        column: Some(candidate_raw.to_string()),
                    };
                    if !resolved.contains(&item) {
                        resolved.push(item);
                    }
                }
                continue;
            }
            let mapped_col =
                if let Some(pos_str) = dep.column.as_deref().and_then(|c| c.strip_prefix("\0@")) {
                    if let Ok(pos) = pos_str.parse::<usize>() {
                        if let Some(cols) = state.relation_columns(&rel_id)
                            && !cols.is_empty()
                        {
                            cols.get(pos)
                                .map(|c| c.name.clone())
                                .or_else(|| dep.column.clone())
                        } else {
                            None
                        }
                    } else {
                        dep.column.clone()
                    }
                } else if let Some(offset_rest) =
                    dep.column.as_deref().and_then(|c| c.strip_prefix("\0>"))
                {
                    if let Some((off_s, name)) = offset_rest.split_once(':')
                        && let Ok(off) = off_s.parse::<usize>()
                    {
                        if let Some(cols) = state.relation_columns(&rel_id)
                            && !cols.is_empty()
                        {
                            cols.iter()
                                .skip(off)
                                .find(|c| c.name == name)
                                .map(|c| c.name.clone())
                                .or_else(|| Some(format!("\0>hidden:{name}")))
                        } else {
                            None
                        }
                    } else {
                        dep.column.clone()
                    }
                } else {
                    dep.column.clone()
                };
            let item = crate::_internal::analysis::mutations::RoutineRelationDependency {
                relation: rel_id,
                column: mapped_col,
            };
            if !resolved.contains(&item) {
                resolved.push(item);
            }
        }
        resolved
    }

    /// Resolves the target types of `CAST` / `::` expressions in a view, routine, or statistics expression.
    pub(crate) fn resolve_cast_types(
        cast_types: &[crate::_internal::analysis::facts::CastTypeReferenceFact],
        state: &AnalysisState,
    ) -> Vec<ObjectId> {
        let mut resolved: Vec<ObjectId> = Vec::new();
        for reference in cast_types {
            let id = Self::resolve_type_lookup_name(&reference.name, state);
            if !resolved.contains(&id) {
                resolved.push(id);
            }
        }
        resolved
    }

    /// Resolves an `ALTER VIEW` fact (`RENAME TO`, `SET SCHEMA`, `OWNER TO`, `ALTER COLUMN ... SET/DROP DEFAULT`, `SET/RESET` reloptions).
    pub(super) fn resolve_alter_view(
        name: &QualifiedName,
        action: &AlterViewAction,
        if_exists: bool,
        state: &AnalysisState,
    ) -> Mutation {
        let action = match action {
            AlterViewAction::RenameTo { new_name } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let mut new_id = ObjectId::new(id.schema.clone(), new_name.resolve());
                new_id.inferred_schema = id.inferred_schema;
                Mutation::Rename(Rename {
                    old_id: id,
                    new_id,
                    if_exists,
                })
            }
            AlterViewAction::SetSchema { new_schema } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let new_id = ObjectId::new(new_schema, &id.name);
                Mutation::Rename(Rename {
                    old_id: id,
                    new_id,
                    if_exists,
                })
            }
            AlterViewAction::OwnerTo { new_owner } => Mutation::ChangeRelationOwner {
                id: Self::resolve_relation_lookup_name(name, state),
                new_owner: new_owner.clone(),
            },
            AlterViewAction::RenameColumn { from, to } => {
                Mutation::AlterTable(crate::_internal::analysis::mutations::AlterTable {
                    id: Self::resolve_relation_lookup_name(name, state),
                    only: false,
                    if_exists,
                    action: crate::_internal::analysis::mutations::AlterTableActionMutation::RenameColumn {
                        from: from.resolve(),
                        to: to.resolve(),
                    },
                })
            }
            AlterViewAction::SetDefault { column, default } => Mutation::SetColumnDefault {
                id: Self::resolve_relation_lookup_name(name, state),
                column: column.clone(),
                default: default.clone(),
            },
            AlterViewAction::DropDefault { column } => Mutation::SetColumnDefault {
                id: Self::resolve_relation_lookup_name(name, state),
                column: column.clone(),
                default: None,
            },
            AlterViewAction::SetOptions { options } => Mutation::SetReloptions {
                id: Self::resolve_relation_lookup_name(name, state),
                kind: ReloptionTarget::View,
                attributes: options.clone(),
            },
            AlterViewAction::ResetOptions { options } => Mutation::ResetReloptions {
                id: Self::resolve_relation_lookup_name(name, state),
                kind: ReloptionTarget::View,
                attributes: options.clone(),
            },
        };
        Mutation::AlterViewFamily(AlterViewFamily {
            id: Self::resolve_relation_lookup_name(name, state),
            kind: RelationKind::View,
            if_exists,
            actions: vec![action],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_materialized_view(
        name: &QualifiedName,
        depends_on: &[QualifiedName],
        if_not_exists: bool,
        with_no_data: bool,
        column_list: &[String],
        access_method: &Option<String>,
        tablespace: &Option<String>,
        options: &[crate::_internal::analysis::facts::AttributeFact],
        select_outputs: &[SelectOutputFact],
        projection_complete: bool,
        select_source: Option<&QualifiedName>,
        view_routines: &[crate::_internal::analysis::facts::RoutineReferenceFact],
        cast_types: &[crate::_internal::analysis::facts::CastTypeReferenceFact],
        column_dependencies: &[crate::_internal::analysis::facts::RoutineRelationReferenceFact],
        state: &AnalysisState,
    ) -> Mutation {
        let source = select_source.map(|source| Self::resolve_relation_lookup_name(source, state));
        let columns = Self::resolve_view_columns(select_outputs, source.as_ref(), state);
        Mutation::CreateMaterializedView(CreateMaterializedView {
            id: Self::resolve_creation_name(name, state),
            depends_on: depends_on
                .iter()
                .map(|dependency| Self::resolve_relation_lookup_name(dependency, state))
                .collect(),
            if_not_exists,
            with_no_data,
            columns,
            column_list: column_list.to_vec(),
            projection_complete,
            routines: Self::resolve_view_routines(view_routines, source.as_ref(), state),
            cast_types: Self::resolve_cast_types(cast_types, state),
            column_dependencies: Self::resolve_view_column_dependencies(column_dependencies, state),
            access_method: access_method.clone(),
            tablespace: tablespace.clone(),
            options: options.to_vec(),
        })
    }

    pub(super) fn resolve_alter_materialized_view(
        name: &QualifiedName,
        actions: &[AlterMaterializedViewActionFact],
        if_exists: bool,
        state: &AnalysisState,
    ) -> Mutation {
        let actions = actions
            .iter()
            .map(|action| {
                Self::resolve_alter_materialized_view_action(name, action, if_exists, state)
            })
            .collect();
        Mutation::AlterViewFamily(AlterViewFamily {
            id: Self::resolve_relation_lookup_name(name, state),
            kind: RelationKind::MaterializedView,
            if_exists,
            actions,
        })
    }

    fn resolve_alter_materialized_view_action(
        name: &QualifiedName,
        action: &AlterMaterializedViewActionFact,
        if_exists: bool,
        state: &AnalysisState,
    ) -> Mutation {
        match action {
            AlterMaterializedViewActionFact::RenameTo { new_name } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let mut new_id = ObjectId::new(id.schema.clone(), new_name.resolve());
                new_id.inferred_schema = id.inferred_schema;
                Mutation::Rename(Rename {
                    old_id: id,
                    new_id,
                    if_exists,
                })
            }
            AlterMaterializedViewActionFact::SetSchema { new_schema } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let new_id = ObjectId::new(new_schema, &id.name);
                Mutation::Rename(Rename {
                    old_id: id,
                    new_id,
                    if_exists,
                })
            }
            AlterMaterializedViewActionFact::OwnerTo { new_owner } => {
                Mutation::ChangeRelationOwner {
                    id: Self::resolve_relation_lookup_name(name, state),
                    new_owner: new_owner.clone(),
                }
            }
            AlterMaterializedViewActionFact::RenameColumn { from, to } => {
                Mutation::AlterTable(crate::_internal::analysis::mutations::AlterTable {
                    id: Self::resolve_relation_lookup_name(name, state),
                    only: false,
                    if_exists,
                    action: crate::_internal::analysis::mutations::AlterTableActionMutation::RenameColumn {
                        from: from.resolve(),
                        to: to.resolve(),
                    },
                })
            }
            AlterMaterializedViewActionFact::SetTablespace { .. }
            | AlterMaterializedViewActionFact::SetAccessMethod { .. }
            | AlterMaterializedViewActionFact::ClusterOn { .. }
            | AlterMaterializedViewActionFact::SetWithoutCluster
            | AlterMaterializedViewActionFact::SetStorage { .. }
            | AlterMaterializedViewActionFact::SetCompression { .. } => {
                Mutation::Opaque(OpaqueMutation::UnsupportedStatement)
            }
            AlterMaterializedViewActionFact::DependsOnExtension { extension_name } => {
                Mutation::AlterMaterializedViewExtensionDependency {
                    id: Self::resolve_relation_lookup_name(name, state),
                    extension: extension_name.resolve(),
                    is_no: false,
                }
            }
            AlterMaterializedViewActionFact::NoDependsOnExtension { extension_name } => {
                Mutation::AlterMaterializedViewExtensionDependency {
                    id: Self::resolve_relation_lookup_name(name, state),
                    extension: extension_name.resolve(),
                    is_no: true,
                }
            }
            AlterMaterializedViewActionFact::SetOptions { options } => Mutation::SetReloptions {
                id: Self::resolve_relation_lookup_name(name, state),
                kind: ReloptionTarget::MaterializedView,
                attributes: options.clone(),
            },
            AlterMaterializedViewActionFact::ResetOptions { options } => {
                Mutation::ResetReloptions {
                    id: Self::resolve_relation_lookup_name(name, state),
                    kind: ReloptionTarget::MaterializedView,
                    attributes: options.clone(),
                }
            }
        }
    }

    pub(super) fn resolve_refresh_materialized_view(
        name: &QualifiedName,
        concurrently: bool,
        with_no_data: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::RefreshMaterializedView(RefreshMaterializedViewMutation {
            id: Self::resolve_relation_lookup_name(name, state),
            concurrently,
            with_no_data,
        })
    }
}
