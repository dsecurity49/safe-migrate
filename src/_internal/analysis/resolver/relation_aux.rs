use super::Resolver;
use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::facts::ViewUpdatabilityFact;
use crate::_internal::analysis::facts::{
    AggregateArgumentFact, AggregateCandidateFact, AggregateReferenceFact, AggregateScopeFact,
    AlterIndexActionFact, AlterMaterializedViewActionFact, AlterViewAction, PolicyCommand,
    ReindexTargetKindFact, SelectOutputFact, StatisticsTarget,
};
use crate::_internal::analysis::mutations::{
    AlterIndexActionMutation, AlterIndexMutation, AlterViewFamily, CreateIndex,
    CreateMaterializedView, CreatePolicyMutation, CreateTriggerMutation, CreateView,
    DropPolicyMutation, DropTriggerMutation, Mutation, OpaqueMutation,
    RefreshMaterializedViewMutation, ReindexTargetMutation, ReloptionTarget, Rename,
    RenameTriggerMutation, ViewColumn, ViewRoutine,
};
use crate::_internal::analysis::state::{AggregateCallArgument, AnalysisState, RelationOverlay};
use crate::_internal::ast::identifiers::{ObjectId, QualifiedName};
use crate::_internal::model::data_type::ParsedDataType;
use crate::_internal::model::index::{IndexOrder, IndexPredicate, WrittenName};
use crate::_internal::model::relation::RelationKind;

enum AggregateCorrelation {
    Outer,
    Local,
    Unknown,
}
use crate::_internal::model::relation::ViewUpdatabilityReason;

impl Resolver {
    pub(super) fn resolve_reindex(
        target_kind: &ReindexTargetKindFact,
        target_name: Option<&QualifiedName>,
        concurrently: bool,
        state: &AnalysisState,
    ) -> Mutation {
        let target = match (target_kind, target_name) {
            // The grammar makes the database name optional for `DATABASE` and
            // `SYSTEM` alike, so both forms carry the same identity.
            (ReindexTargetKindFact::Database, name_opt) => Some(ReindexTargetMutation::Database(
                name_opt.map(|name| name.name.resolve()).unwrap_or_default(),
            )),
            (ReindexTargetKindFact::Schema, Some(name)) => {
                Some(ReindexTargetMutation::Schema(name.name.resolve()))
            }
            (ReindexTargetKindFact::System, name_opt) => Some(ReindexTargetMutation::System(
                name_opt.map(|n| n.name.resolve()),
            )),
            (ReindexTargetKindFact::Table, Some(name)) => Some(ReindexTargetMutation::Table(
                Self::resolve_relation_lookup_name(name, state),
            )),
            (ReindexTargetKindFact::Index, Some(name)) => Some(ReindexTargetMutation::Index(
                Self::resolve_relation_lookup_name(name, state),
            )),
            _ => None, // Syntax error recovery states (missing required names)
        };

        Mutation::Reindex {
            target,
            concurrently,
        }
    }

    /// Resolve a view's columns, updatability, routines, and cast dependencies
    /// against the current state. Materialized-view sources disable automatic
    /// updatability even when the SELECT shape qualifies.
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
                            // of this name is still the one PostgreSQL picked.
                            let same_schema: Vec<_> =
                                state.routine_overloads_under(&name).cloned().collect();
                            if same_schema.len() == 1 {
                                Some(same_schema[0].clone())
                            } else if name.inferred_schema {
                                state.unique_routine_named(&ObjectId::new(
                                    name.schema.clone(),
                                    name.name.clone(),
                                ))
                            } else {
                                None
                            }
                        }),
                }
            })
            .collect()
    }

    /// The types a view body casts to, as identities the drop path can match.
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
                    if let Some(col_name) = cols
                        .iter()
                        .find(|c| c.name == candidate_raw)
                        .map(|c| c.name.clone())
                    {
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
                } else if !candidate_raw.starts_with("\0@") {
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
            let mapped_col = match dep.column.as_deref().and_then(|c| c.strip_prefix("\0@")) {
                Some(pos_str) => {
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
                }
                None => dep.column.clone(),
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
                Mutation::Rename(Rename { old_id: id, new_id })
            }
            AlterViewAction::SetSchema { new_schema } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let new_id = ObjectId::new(new_schema, &id.name);
                Mutation::Rename(Rename { old_id: id, new_id })
            }
            AlterViewAction::OwnerTo { new_owner } => Mutation::ChangeRelationOwner {
                id: Self::resolve_relation_lookup_name(name, state),
                new_owner: new_owner.clone(),
            },
            AlterViewAction::RenameColumn { .. } => {
                Mutation::Opaque(OpaqueMutation::UnsupportedStatement)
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
            .map(|action| Self::resolve_alter_materialized_view_action(name, action, state))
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
        state: &AnalysisState,
    ) -> Mutation {
        match action {
            AlterMaterializedViewActionFact::RenameTo { new_name } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let mut new_id = ObjectId::new(id.schema.clone(), new_name.resolve());
                new_id.inferred_schema = id.inferred_schema;
                Mutation::Rename(Rename { old_id: id, new_id })
            }
            AlterMaterializedViewActionFact::SetSchema { new_schema } => {
                let id = Self::resolve_relation_lookup_name(name, state);
                let new_id = ObjectId::new(new_schema, &id.name);
                Mutation::Rename(Rename { old_id: id, new_id })
            }
            AlterMaterializedViewActionFact::OwnerTo { new_owner } => {
                Mutation::ChangeRelationOwner {
                    id: Self::resolve_relation_lookup_name(name, state),
                    new_owner: new_owner.clone(),
                }
            }
            AlterMaterializedViewActionFact::RenameColumn { .. }
            | AlterMaterializedViewActionFact::SetTablespace { .. }
            | AlterMaterializedViewActionFact::SetAccessMethod { .. }
            | AlterMaterializedViewActionFact::ClusterOn { .. }
            | AlterMaterializedViewActionFact::SetWithoutCluster
            | AlterMaterializedViewActionFact::SetStorage { .. }
            | AlterMaterializedViewActionFact::SetCompression { .. }
            | AlterMaterializedViewActionFact::DependsOnExtension { .. }
            | AlterMaterializedViewActionFact::NoDependsOnExtension { .. } => {
                Mutation::Opaque(OpaqueMutation::UnsupportedStatement)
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_index(
        name: &QualifiedName,
        relation: &QualifiedName,
        if_not_exists: bool,
        concurrently: bool,
        only: bool,
        using_method: &Option<String>,
        predicate: &IndexPredicate,
        unique: bool,
        nulls_not_distinct: bool,
        key_columns: &[String],
        key_expressions: &[Option<ExprIr>],
        key_orders: &[IndexOrder],
        key_opclasses: &[Option<WrittenName>],
        key_collations: &[Option<WrittenName>],
        included_columns: &[String],
        state: &AnalysisState,
    ) -> Mutation {
        let table = Self::resolve_relation_lookup_name(relation, state);
        // PostgreSQL places an unqualified index in the indexed relation's
        // schema, not the first schema in search_path.
        let id = if name.schema.is_some() {
            Self::resolve_creation_name(name, state)
        } else {
            ObjectId::new(table.schema.clone(), name.name.resolve())
        };
        Mutation::CreateIndex(CreateIndex {
            id,
            table,
            if_not_exists,
            concurrently,
            only,
            using_method: using_method.clone(),
            predicate: predicate.clone(),
            unique,
            nulls_not_distinct,
            key_columns: key_columns.to_vec(),
            key_expressions: key_expressions.to_vec(),
            key_orders: key_orders.to_vec(),
            key_opclasses: key_opclasses.to_vec(),
            key_collations: key_collations.to_vec(),
            included_columns: included_columns.to_vec(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_policy(
        name: &str,
        table: &QualifiedName,
        permissive: bool,
        command: &PolicyCommand,
        roles: &[crate::_internal::analysis::facts::RoleFact],
        using_columns: &Option<Vec<String>>,
        check_columns: &Option<Vec<String>>,
        semantics_complete: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreatePolicy(CreatePolicyMutation {
            name: name.to_string(),
            table: Self::resolve_relation_lookup_name(table, state),
            permissive,
            command: command.clone(),
            roles: roles.to_vec(),
            using_columns: using_columns.clone(),
            check_columns: check_columns.clone(),
            semantics_complete,
        })
    }

    pub(super) fn resolve_alter_policy(
        fact: &crate::_internal::analysis::facts::AlterPolicyFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterPolicy(crate::_internal::analysis::mutations::AlterPolicyMutation {
            name: fact.name.clone(),
            table: Self::resolve_relation_lookup_name(&fact.table, state),
            action: fact.action.clone(),
        })
    }

    pub(super) fn resolve_drop_policy(
        name: &str,
        table: &QualifiedName,
        if_exists: bool,
        cascade: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropPolicy(DropPolicyMutation {
            name: name.to_string(),
            table: Self::resolve_relation_lookup_name(table, state),
            if_exists,
            cascade,
        })
    }

    pub(super) fn resolve_create_rule(
        fact: &crate::_internal::analysis::facts::CreateRuleFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreateRule(crate::_internal::analysis::mutations::CreateRuleMutation {
            name: fact.name.clone(),
            table: Self::resolve_relation_lookup_name(&fact.table, state),
            or_replace: fact.or_replace,
            event: fact.event,
            is_instead: fact.is_instead,
            has_where: fact.has_where,
        })
    }

    pub(super) fn resolve_alter_rule(
        fact: &crate::_internal::analysis::facts::AlterRuleFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::AlterRule(crate::_internal::analysis::mutations::AlterRuleMutation {
            name: fact.name.clone(),
            table: Self::resolve_relation_lookup_name(&fact.table, state),
            new_name: fact.new_name.clone(),
        })
    }

    pub(super) fn resolve_drop_rule(
        fact: &crate::_internal::analysis::facts::DropRuleFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropRule(crate::_internal::analysis::mutations::DropRuleMutation {
            name: fact.name.clone(),
            table: Self::resolve_relation_lookup_name(&fact.table, state),
            if_exists: fact.if_exists,
            cascade: fact.cascade,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_trigger(
        name: &str,
        table: &QualifiedName,
        function: &Option<QualifiedName>,
        row_level: bool,
        timing_event_mask: u8,
        or_replace: bool,
        update_of_columns: &[String],
        when_columns: &[String],
        state: &AnalysisState,
    ) -> Mutation {
        let Some(function) = function else {
            return Mutation::Opaque(OpaqueMutation::UnsupportedStatement);
        };
        let function_id = Self::resolve_routine_lookup_name(function, &[], state);
        Mutation::CreateTrigger(CreateTriggerMutation {
            name: name.to_string(),
            table: Self::resolve_relation_lookup_name(table, state),
            function_id,
            row_level,
            timing_event_mask,
            or_replace,
            update_of_columns: update_of_columns.to_vec(),
            when_columns: when_columns.to_vec(),
        })
    }

    pub(super) fn resolve_drop_trigger(
        name: &str,
        table: &QualifiedName,
        if_exists: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropTrigger(DropTriggerMutation {
            name: name.to_string(),
            table: Self::resolve_relation_lookup_name(table, state),
            if_exists,
        })
    }

    pub(super) fn resolve_alter_trigger(
        name: &str,
        table: &QualifiedName,
        action: &crate::_internal::analysis::facts::AlterTriggerActionFact,
        state: &AnalysisState,
    ) -> Mutation {
        let table_id = Self::resolve_relation_lookup_name(table, state);
        match action {
            crate::_internal::analysis::facts::AlterTriggerActionFact::RenameTo(new_name) => {
                Mutation::RenameTrigger(RenameTriggerMutation {
                    name: name.to_string(),
                    table: table_id,
                    new_name: new_name.clone(),
                })
            }
            crate::_internal::analysis::facts::AlterTriggerActionFact::DependsOnExtension(ext) => {
                Mutation::AlterTriggerExtensionDependency(
                    crate::_internal::analysis::mutations::AlterTriggerExtensionDependencyMutation {
                        name: name.to_string(),
                        table: table_id,
                        extension: ext.clone(),
                        is_no: false,
                    },
                )
            }
            crate::_internal::analysis::facts::AlterTriggerActionFact::NoDependsOnExtension(
                ext,
            ) => Mutation::AlterTriggerExtensionDependency(
                crate::_internal::analysis::mutations::AlterTriggerExtensionDependencyMutation {
                    name: name.to_string(),
                    table: table_id,
                    extension: ext.clone(),
                    is_no: true,
                },
            ),
        }
    }

    pub(super) fn resolve_create_event_trigger(
        fact: &crate::_internal::analysis::facts::CreateEventTriggerFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreateEventTrigger(
            crate::_internal::analysis::mutations::CreateEventTriggerMutation {
                name: fact.name.clone(),
                event: fact.event.clone(),
                function_id: Self::resolve_routine_lookup_name(&fact.function, &[], state),
            },
        )
    }

    pub(super) fn resolve_alter_event_trigger(
        fact: &crate::_internal::analysis::facts::AlterEventTriggerFact,
    ) -> Mutation {
        Mutation::AlterEventTrigger(
            crate::_internal::analysis::mutations::AlterEventTriggerMutation {
                name: fact.name.clone(),
                action: fact.action.clone(),
            },
        )
    }

    pub(super) fn resolve_drop_event_trigger(
        fact: &crate::_internal::analysis::facts::DropEventTriggerFact,
    ) -> Mutation {
        Mutation::DropEventTrigger(
            crate::_internal::analysis::mutations::DropEventTriggerMutation {
                name: fact.name.clone(),
                if_exists: fact.if_exists,
                cascade: fact.cascade,
            },
        )
    }

    pub(super) fn resolve_create_access_method(
        fact: &crate::_internal::analysis::facts::CreateAccessMethodFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreateAccessMethod(
            crate::_internal::analysis::mutations::CreateAccessMethodMutation {
                name: fact.name.clone(),
                method_type: fact.method_type,
                handler_id: Self::resolve_routine_lookup_name(
                    &fact.handler,
                    &["internal".to_string()],
                    state,
                ),
            },
        )
    }

    pub(super) fn resolve_drop_access_method(
        fact: &crate::_internal::analysis::facts::DropAccessMethodFact,
    ) -> Mutation {
        Mutation::DropAccessMethod(
            crate::_internal::analysis::mutations::DropAccessMethodMutation {
                name: fact.name.clone(),
                if_exists: fact.if_exists,
                cascade: fact.cascade,
            },
        )
    }

    pub(super) fn resolve_create_tablespace(
        fact: &crate::_internal::analysis::facts::CreateTablespaceFact,
    ) -> Mutation {
        Mutation::CreateTablespace(
            crate::_internal::analysis::mutations::CreateTablespaceMutation {
                name: fact.name.clone(),
                owner: fact.owner.clone(),
                location: fact.location.clone(),
            },
        )
    }

    pub(super) fn resolve_alter_tablespace(
        fact: &crate::_internal::analysis::facts::AlterTablespaceFact,
    ) -> Mutation {
        Mutation::AlterTablespace(
            crate::_internal::analysis::mutations::AlterTablespaceMutation {
                name: fact.name.clone(),
                action: fact.action.clone(),
            },
        )
    }

    pub(super) fn resolve_drop_tablespace(
        fact: &crate::_internal::analysis::facts::DropTablespaceFact,
    ) -> Mutation {
        Mutation::DropTablespace(
            crate::_internal::analysis::mutations::DropTablespaceMutation {
                name: fact.name.clone(),
                if_exists: fact.if_exists,
            },
        )
    }

    pub(super) fn resolve_cluster(
        fact: &crate::_internal::analysis::facts::ClusterFact,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::Cluster(crate::_internal::analysis::mutations::ClusterMutation {
            table: fact
                .table
                .as_ref()
                .map(|t| Self::resolve_relation_lookup_name(t, state)),
            index_name: fact.index_name.clone(),
            verbose: fact.verbose,
        })
    }

    pub(super) fn resolve_alter_system(
        fact: &crate::_internal::analysis::facts::AlterSystemFact,
    ) -> Mutation {
        Mutation::AlterSystem(crate::_internal::analysis::mutations::AlterSystemMutation {
            action: fact.action.clone(),
        })
    }

    pub(super) fn resolve_alter_index(
        name: &QualifiedName,
        if_exists: bool,
        actions: &[AlterIndexActionFact],
        state: &AnalysisState,
    ) -> Mutation {
        let index_id = Self::resolve_relation_lookup_name(name, state);
        let resolved_actions = actions
            .iter()
            .map(|action| match action {
                AlterIndexActionFact::RenameTo { new_name } => {
                    let mut new_id = ObjectId::new(index_id.schema.clone(), new_name.resolve());
                    new_id.inferred_schema = index_id.inferred_schema;
                    AlterIndexActionMutation::RenameTo { new_id }
                }
                AlterIndexActionFact::SetTablespace { new_tablespace } => {
                    AlterIndexActionMutation::SetTablespace {
                        tablespace_name: new_tablespace.resolve(),
                    }
                }
                AlterIndexActionFact::AttachPartition { partition_name } => {
                    let partition_id = Self::resolve_relation_lookup_name(partition_name, state);
                    AlterIndexActionMutation::AttachPartition { partition_id }
                }
                AlterIndexActionFact::DependsOnExtension { extension_name } => {
                    AlterIndexActionMutation::DependsOnExtension {
                        extension_name: extension_name.resolve(),
                    }
                }
                AlterIndexActionFact::NoDependsOnExtension { extension_name } => {
                    AlterIndexActionMutation::NoDependsOnExtension {
                        extension_name: extension_name.resolve(),
                    }
                }
                AlterIndexActionFact::SetStatistics { column, target } => {
                    AlterIndexActionMutation::SetStatistics {
                        column: column.clone(),
                        target: match target {
                            StatisticsTarget::Default => StatisticsTarget::Default,
                            StatisticsTarget::Value(n) => StatisticsTarget::Value(*n),
                        },
                    }
                }
                AlterIndexActionFact::SetOptions { options } => {
                    AlterIndexActionMutation::SetOptions {
                        options: options.clone(),
                    }
                }
                AlterIndexActionFact::ResetOptions { options } => {
                    AlterIndexActionMutation::ResetOptions {
                        options: options.clone(),
                    }
                }
            })
            .collect();

        Mutation::AlterIndex(AlterIndexMutation {
            index_id,
            if_exists,
            actions: resolved_actions,
        })
    }
}
