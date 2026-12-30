//! Schema and overload resolution pass that converts syntax-level [`StatementFact`]s into [`Mutation`]s.
//!
//! Binds unqualified table, view, index, type, sequence, statistics, and routine names against
//! the active PostgreSQL `search_path` (including `pg_temp` and implicit `pg_catalog`) and
//! normalizes routine parameter signatures before the state machine applies each mutation.

use crate::_internal::analysis::facts::StatementFact;
use crate::_internal::analysis::mutations::{Mutation, OpaqueMutation};
use crate::_internal::analysis::namespace::{SearchPathEntry, temp_object_id};
use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::ast::identifiers::{ObjectId, QualifiedName};
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;
use crate::_internal::model::data_type::{ParsedDataType, TypeIdentity};
use crate::_internal::report::violations::ObjectKind;

mod extension;
mod relation;
mod replication;
mod routine;
mod schema;
mod security;
mod sequence;
mod session;
mod triggers_policies;
mod types;
mod views;

/// Resolves syntax-level [`StatementFact`]s into state-machine [`Mutation`]s using the current catalog state and `search_path`.
pub(crate) struct Resolver;

impl Resolver {
    /// Resolves the target schema for a newly created object: uses an explicit schema if written,
    /// otherwise selects the first existing schema on the active `search_path`.
    fn resolve_creation_name(name: &QualifiedName, state: &AnalysisState) -> ObjectId {
        if let Some(schema) = &name.schema {
            return ObjectId::new(schema.resolve(), name.name.resolve());
        }

        // An unqualified creation targets the first already-existing path
        // schema.  An empty or unresolved path leaves no provable target, so
        // the state machine taints or rejects it where the answer matters.
        let schema = state
            .creation_schema()
            .map(str::to_string)
            .or_else(|| {
                state
                    .search_path()
                    .first()
                    .and_then(SearchPathEntry::name)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let mut id = ObjectId::new(schema, name.name.resolve());
        id.inferred_schema = true;
        id
    }

    /// Creation target for a relation declared `TEMPORARY`, which PostgreSQL
    /// always places in the session schema rather than the path.
    ///
    /// An explicitly named schema is kept so the state machine can reject it,
    /// as PostgreSQL does for a temporary relation in a permanent schema.
    pub(super) fn resolve_temp_creation_name(
        name: &QualifiedName,
        _state: &AnalysisState,
    ) -> ObjectId {
        match &name.schema {
            Some(schema) => ObjectId::new(schema.resolve(), name.name.resolve()),
            None => temp_object_id(&name.name.resolve()),
        }
    }

    /// Resolves an existing object name by walking the namespace's effective search path and
    /// returning the first schema where `present` holds, or falling back to the first search-path entry.
    fn resolve_in_namespace(
        name: &QualifiedName,
        object_name: String,
        state: &AnalysisState,
        present: impl Fn(&AnalysisState, &ObjectId) -> bool,
        search: impl Fn(&AnalysisState) -> Vec<SearchPathEntry>,
    ) -> ObjectId {
        if let Some(schema_ident) = &name.schema {
            return ObjectId::new(schema_ident.resolve(), object_name);
        }

        for entry in search(state) {
            let Some(schema) = entry.searched_schema() else {
                continue;
            };
            let mut candidate = ObjectId::new(schema, object_name.clone());
            if present(state, &candidate) {
                candidate.inferred_schema = true;
                return candidate;
            }
        }

        // An empty path searches nothing, so no schema may be inferred. The
        // inference follows the path the lookup actually searched.
        let path = search(state);
        let schema = path
            .first()
            .and_then(SearchPathEntry::name)
            .unwrap_or_default();
        let mut id = ObjectId::new(schema, object_name);
        id.inferred_schema = true;
        id
    }

    /// Resolves an extended statistics object name across the active search path.
    pub(super) fn resolve_statistics_lookup_name(
        name: &QualifiedName,
        state: &AnalysisState,
    ) -> ObjectId {
        Self::resolve_in_namespace(
            name,
            name.name.resolve(),
            state,
            AnalysisState::extended_statistics_is_present,
            AnalysisState::routine_search_path,
        )
    }

    /// Normalizes a cast source or target type to its canonical `schema.type` identity.
    pub(super) fn resolve_cast_type_identity(raw: &str, state: &AnalysisState) -> String {
        if let Some(id) = state.resolve_type_reference(raw) {
            return id.to_string();
        }
        Self::normalize_function_arg_type(raw, state.builtin_types()).render()
    }

    /// Resolves a table, view, materialized view, sequence, or index lookup name across `relation_search_path`.
    fn resolve_relation_lookup_name(name: &QualifiedName, state: &AnalysisState) -> ObjectId {
        Self::resolve_in_namespace(
            name,
            name.name.resolve(),
            state,
            AnalysisState::relation_namespace_object_is_present,
            AnalysisState::relation_search_path,
        )
    }

    /// A `schema-drift` diagnostic for an object the baseline provably lacks.
    pub(super) fn unresolved_reference(
        kind: ObjectKind,
        id: &ObjectId,
        state: &AnalysisState,
    ) -> Option<Mutation> {
        // A miss only proves absence with a synced baseline; an object created
        // earlier in the migration is present locally.
        let absent = !state.relation_namespace_object_is_present(id)
            && state.relation_absence_is_authoritative(id);
        absent.then(|| {
            Mutation::Opaque(OpaqueMutation::UnresolvedReference {
                object_kind: kind,
                object_name: id.to_string(),
            })
        })
    }

    /// Resolves a data type or domain lookup name across `relation_search_path`, routing array types (`T[]`)
    /// through their element type.
    fn resolve_type_lookup_name(name: &QualifiedName, state: &AnalysisState) -> ObjectId {
        if name.schema.is_none() {
            // An array type is never independently addressable: it resolves
            // through its element, whose schema decides the identity. The
            // namespace walk cannot see that, because no overlay carries an
            // array name.
            let reference = name.name.resolve();
            if reference.ends_with("[]")
                && let Some(array) = state.resolve_type_reference(&reference)
            {
                return array;
            }
        }
        Self::resolve_in_namespace(
            name,
            name.name.resolve(),
            state,
            AnalysisState::type_is_present,
            AnalysisState::relation_search_path,
        )
    }

    /// A routine reference that carries no argument types: the namespace is
    /// the routine one, and the presence test matches any overload.
    pub(super) fn resolve_routine_namespace_name(
        name: &QualifiedName,
        state: &AnalysisState,
    ) -> ObjectId {
        Self::resolve_in_namespace(
            name,
            name.name.resolve(),
            state,
            AnalysisState::routine_named_is_present,
            AnalysisState::routine_search_path,
        )
    }

    /// Resolves a routine signature (`name(arg_types)`) across `routine_search_path` without filtering by routine kind.
    pub(super) fn resolve_routine_lookup_name(
        name: &QualifiedName,
        params: &[String],
        state: &AnalysisState,
    ) -> ObjectId {
        Self::resolve_routine_lookup_name_filtered(name, params, state, |_| true)
    }

    /// Resolves a routine lookup signature filtered by expected `RoutineKind` (for example,
    /// excluding procedures in `ALTER/DROP FUNCTION` or requiring procedures in `ALTER/DROP PROCEDURE`).
    ///
    /// Also handles omitted argument lists (`DROP FUNCTION foo`) and unmarked procedure parameter lists
    /// that may match `OUT` parameters in PostgreSQL.
    pub(super) fn resolve_routine_lookup_name_filtered(
        name: &QualifiedName,
        params: &[String],
        state: &AnalysisState,
        expected: fn(crate::_internal::model::function::RoutineKind) -> bool,
    ) -> ObjectId {
        if params.len() == 1 && params[0] == "\0omitted" {
            let bare_name = name.name.resolve();
            let (base_schema, candidates, all_kinds) = if let Some(schema) = &name.schema {
                let base = ObjectId::new(schema.resolve(), bare_name.clone());
                let mut cands: Vec<_> = state
                    .routine_overloads_under_matching(&base, expected)
                    .cloned()
                    .collect();
                cands.sort();
                let mut all: Vec<_> = state.routine_overloads_under(&base).cloned().collect();
                all.sort();
                (base.schema, cands, all)
            } else {
                let mut seen_arg_lists = std::collections::HashSet::new();
                let mut visible_matching = Vec::new();
                let mut visible_all = Vec::new();
                let mut first_schema = None;
                for entry in state.routine_search_path() {
                    let Some(schema) = entry.searched_schema() else {
                        continue;
                    };
                    let base = ObjectId::new(schema, bare_name.clone());
                    let mut schema_all: Vec<_> =
                        state.routine_overloads_under(&base).cloned().collect();
                    schema_all.sort();
                    let schema_matching: std::collections::HashSet<_> = state
                        .routine_overloads_under_matching(&base, expected)
                        .cloned()
                        .collect();
                    for id in schema_all {
                        let arg_suffix = state
                            .local
                            .functions
                            .get(&id)
                            .and_then(|ov| match ov {
                                crate::_internal::model::function::FunctionOverlay::Present(st) => {
                                    Some(format!("({})", st.signature_arg_identities().join(",")))
                                }
                                _ => None,
                            })
                            .unwrap_or_else(|| "()".to_string());
                        if seen_arg_lists.insert(arg_suffix) {
                            if first_schema.is_none() {
                                first_schema = Some(schema.to_string());
                            }
                            if schema_matching.contains(&id) {
                                visible_matching.push(id.clone());
                            }
                            visible_all.push(id);
                        }
                    }
                }
                let fallback_schema = first_schema
                    .unwrap_or_else(|| Self::resolve_routine_namespace_name(name, state).schema);
                (fallback_schema, visible_matching, visible_all)
            };
            return match candidates.as_slice() {
                [only] => only.clone(),
                [first, _, ..] => {
                    ObjectId::new(first.schema.clone(), format!("{bare_name}(\0ambiguous)"))
                }
                [] => {
                    if !all_kinds.is_empty() {
                        ObjectId::new(base_schema, format!("{bare_name}(\0not_found)"))
                    } else {
                        Self::resolve_in_namespace(
                            name,
                            format!("{bare_name}()"),
                            state,
                            AnalysisState::routine_is_present,
                            AnalysisState::routine_search_path,
                        )
                    }
                }
            };
        }
        let all_unmarked =
            !params.is_empty() && params.iter().all(|p| p.starts_with("\0unmarked:"));
        let normalized_params: Vec<String> = params
            .iter()
            .map(|param| {
                let raw = param.strip_prefix("\0unmarked:").unwrap_or(param);
                Self::routine_arg_identity(raw, state)
            })
            .collect();
        let signature = normalized_params.join(",");
        let bare_name = name.name.resolve();
        let object_name = format!("{bare_name}({signature})");
        let input_resolved = Self::resolve_in_namespace(
            name,
            object_name,
            state,
            |s, id| {
                s.routine_is_present(id)
                    && matches!(
                        s.local.functions.get(id),
                        Some(crate::_internal::model::function::FunctionOverlay::Present(st))
                            if expected(st.routine_kind)
                    )
            },
            AnalysisState::routine_search_path,
        );
        if all_unmarked {
            let schemas: Vec<String> = if let Some(ref s) = name.schema {
                vec![s.resolve()]
            } else {
                state
                    .routine_search_path()
                    .into_iter()
                    .filter_map(|e| e.searched_schema().map(str::to_string))
                    .collect()
            };
            let mut all_arg_match = None;
            for schema in schemas {
                let base = ObjectId::new(schema, bare_name.clone());
                for id in state.routine_overloads_under_matching(&base, expected) {
                    if let Some(crate::_internal::model::function::FunctionOverlay::Present(st)) =
                        state.local.functions.get(id)
                        && st.routine_kind
                            == crate::_internal::model::function::RoutineKind::Procedure
                        && st.parameters.iter().any(|p| p.mode.is_output())
                    {
                        let all_tys: Vec<String> = st
                            .parameters
                            .iter()
                            .map(|p| Self::routine_arg_identity(&p.ty, state))
                            .collect();
                        if all_tys == normalized_params {
                            all_arg_match = Some(id.clone());
                            break;
                        }
                    }
                }
                if all_arg_match.is_some() {
                    break;
                }
            }
            if let Some(proc_id) = all_arg_match {
                let input_exists = matches!(
                    state.local.functions.get(&input_resolved),
                    Some(crate::_internal::model::function::FunctionOverlay::Present(st))
                        if expected(st.routine_kind)
                );
                if input_exists && input_resolved != proc_id {
                    return ObjectId::new(proc_id.schema, format!("{bare_name}(\0ambiguous)"));
                }
                return proc_id;
            }
        }
        input_resolved
    }

    /// Resolves an index referenced by `ADD CONSTRAINT ... USING INDEX` or `CLUSTER ON` into the table's schema.
    fn resolve_constraint_index_name(name: &QualifiedName, table: &ObjectId) -> ObjectId {
        let schema = name
            .schema
            .as_ref()
            .map(|schema| schema.resolve())
            .unwrap_or_else(|| table.schema.clone());
        ObjectId::new(schema, name.name.resolve())
    }

    /// Builds the canonical `schema.name(arg_types)` [`ObjectId`] for a routine being created,
    /// excluding `OUT` parameters from the identity signature.
    fn resolve_function_id(
        name: &QualifiedName,
        params: &[crate::_internal::analysis::facts::ParamFact],
        state: &AnalysisState,
    ) -> ObjectId {
        let base_id = Self::resolve_creation_name(name, state);
        let sig = params
            .iter()
            .filter(|p| {
                !matches!(
                    &p.mode,
                    crate::_internal::analysis::facts::ParamModeFact::Out
                )
            })
            .map(|p| p.ty.clone())
            .collect::<Vec<_>>()
            .join(",");
        Self::resolve_function_id_by_sig(&base_id, &sig, state)
    }

    /// Normalizes each comma-separated argument type in `sig` and appends `({normalized_sig})` to `base_id`.
    fn resolve_function_id_by_sig(
        base_id: &ObjectId,
        sig: &str,
        state: &AnalysisState,
    ) -> ObjectId {
        let normalized_sig = crate::_internal::analysis::state::split_top_level(sig, ',')
            .into_iter()
            .map(|raw| Self::routine_arg_identity(raw, state))
            .collect::<Vec<_>>()
            .join(",");

        let mut id = ObjectId::new(
            base_id.schema.clone(),
            format!("{}({})", base_id.name, normalized_sig),
        );
        id.inferred_schema = base_id.inferred_schema;
        id
    }

    /// PostgreSQL identifies a routine by its argument type OIDs, so two
    /// spellings of one type are one signature. Resolve against state where
    /// possible and fall back to the canonical spelling otherwise.
    fn routine_arg_identity(raw: &str, state: &AnalysisState) -> String {
        if let Some(id) = state.resolve_type_reference(raw) {
            return id.to_string();
        }
        let identity = Self::normalize_function_arg_type(raw, state.builtin_types());
        // An unresolved custom type renders to nothing, so two distinct ones
        // would collapse into one signature. Keep its written name instead.
        if identity.is_unknown() {
            return ParsedDataType::parse(raw, state.builtin_types()).to_string();
        }
        identity.render()
    }

    /// Parses a SQL parameter type string into its canonical [`TypeIdentity`] (for example, `int` -> `integer`).
    pub(crate) fn normalize_function_arg_type(
        raw: &str,
        catalogue: &BuiltinTypeCatalogue,
    ) -> TypeIdentity {
        TypeIdentity::from_syntax(&ParsedDataType::parse(raw, catalogue))
    }

    /// Turn a statement fact into the mutations the state machine applies.
    /// Unresolved or unsupported references become opaque mutations so rules can
    /// report them.
    pub(crate) fn resolve(fact: &StatementFact, state: &AnalysisState) -> Vec<Mutation> {
        let mut mutations = Vec::new();
        match fact {
            StatementFact::CreateSchema {
                name,
                if_not_exists,
                authorization,
            } => {
                mutations.push(Self::resolve_create_schema(
                    name,
                    *if_not_exists,
                    authorization,
                ));
            }
            StatementFact::CommentOnRelation { target } => {
                mutations.push(Mutation::CommentOnRelation {
                    target: Self::resolve_relation_lookup_name(target, state),
                });
            }
            StatementFact::CommentOnColumn { relation, column } => {
                mutations.push(Mutation::CommentOnColumn {
                    target: Self::resolve_relation_lookup_name(relation, state),
                    column: column.clone(),
                });
            }
            StatementFact::CommentOnSchema { schema } => {
                mutations.push(Mutation::CommentOnSchema {
                    schema: schema.clone(),
                });
            }
            StatementFact::CommentOnType { ty } => {
                mutations.push(Mutation::CommentOnType { ty: ty.clone() });
            }
            StatementFact::CommentOnConstraint {
                table,
                domain,
                constraint,
            } => {
                mutations.push(Mutation::CommentOnConstraint {
                    table: table
                        .as_ref()
                        .map(|t| Self::resolve_relation_lookup_name(t, state)),
                    domain: domain.clone(),
                    constraint: constraint.clone(),
                });
            }
            StatementFact::CommentOnFunction { name, arg_types } => {
                mutations.push(Mutation::CommentOnFunction {
                    name: Self::resolve_routine_namespace_name(name, state),
                    explicit_schema: name.schema.is_some(),
                    arg_types: arg_types.clone(),
                });
            }
            StatementFact::SchemaNeutralNoop => mutations.push(Mutation::NoStateChange {
                reason: "metadata outside the modeled schema state",
            }),
            StatementFact::Reindex {
                target_kind,
                target_name,
                concurrently,
            } => mutations.push(Self::resolve_reindex(
                target_kind,
                target_name.as_ref(),
                *concurrently,
                state,
            )),
            StatementFact::AlterSchema { name, action } => {
                mutations.push(Self::resolve_alter_schema(name, action));
            }
            StatementFact::DropSchema {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_schema(names, *if_exists, *cascade));
            }
            StatementFact::CreateTable {
                name,
                if_not_exists,
                as_select,
                with_no_data,
                persistence,
                on_commit,
                columns,
                foreign_keys,
                table_constraints,
                partition_by,
                partition_keys,
                partition_strategy,
                partition_of,
                partition_bound,
                inherits,
                like_sources,
                of_type,
                select_source,
                select_outputs,
                select_projection_complete,
                access_method,
                tablespace,
                options,
            } => {
                mutations.push(Self::resolve_create_table(
                    name,
                    *if_not_exists,
                    *as_select,
                    *with_no_data,
                    persistence,
                    *on_commit,
                    columns,
                    foreign_keys,
                    table_constraints,
                    partition_by,
                    partition_keys,
                    partition_strategy,
                    partition_of,
                    partition_bound,
                    inherits,
                    like_sources,
                    of_type,
                    select_source,
                    select_outputs,
                    *select_projection_complete,
                    access_method,
                    tablespace,
                    options,
                    state,
                ));
            }
            StatementFact::CreateView {
                name,
                or_replace,
                depends_on,
                column_list,
                options,
                updatability,
                updatability_without_aggregates,
                aggregate_candidates,
                select_outputs,
                select_projection_complete,
                select_source,
                select_source_name,
                routines,
                cast_types,
                column_dependencies,
            } => {
                mutations.push(Self::resolve_create_view(
                    name,
                    *or_replace,
                    depends_on,
                    column_list,
                    options,
                    *updatability,
                    *updatability_without_aggregates,
                    aggregate_candidates,
                    select_outputs,
                    *select_projection_complete,
                    select_source.as_ref(),
                    select_source_name.as_deref(),
                    routines,
                    cast_types,
                    column_dependencies,
                    state,
                ));
            }
            StatementFact::AlterView {
                name,
                action,
                if_exists,
            } => {
                mutations.push(Self::resolve_alter_view(name, action, *if_exists, state));
            }
            StatementFact::CreateMaterializedView {
                name,
                depends_on,
                if_not_exists,
                with_no_data,
                column_list,
                access_method,
                tablespace,
                options,
                select_outputs,
                select_projection_complete,
                select_source,
                routines,
                cast_types,
                column_dependencies,
            } => {
                mutations.push(Self::resolve_create_materialized_view(
                    name,
                    depends_on,
                    *if_not_exists,
                    *with_no_data,
                    column_list,
                    access_method,
                    tablespace,
                    options,
                    select_outputs,
                    *select_projection_complete,
                    select_source.as_ref(),
                    routines,
                    cast_types,
                    column_dependencies,
                    state,
                ));
            }
            StatementFact::AlterMaterializedView {
                name,
                actions,
                if_exists,
            } => {
                mutations.push(Self::resolve_alter_materialized_view(
                    name, actions, *if_exists, state,
                ));
            }
            StatementFact::RefreshMaterializedView {
                name,
                concurrently,
                with_no_data,
            } => {
                mutations.push(Self::resolve_refresh_materialized_view(
                    name,
                    *concurrently,
                    *with_no_data,
                    state,
                ));
            }
            StatementFact::CreateIndex {
                name,
                explicit_name,
                relation,
                if_not_exists,
                concurrently,
                only,
                using_method,
                predicate,
                unique,
                nulls_not_distinct,
                key_columns,
                key_expressions,
                has_bare_literal_key,
                key_orders,
                key_opclasses,
                key_collations,
                included_columns,
                tablespace,
                options,
            } => {
                mutations.push(Self::resolve_create_index(
                    name,
                    *explicit_name,
                    relation,
                    *if_not_exists,
                    *concurrently,
                    *only,
                    using_method,
                    predicate,
                    *unique,
                    *nulls_not_distinct,
                    key_columns,
                    key_expressions,
                    *has_bare_literal_key,
                    key_orders,
                    key_opclasses,
                    key_collations,
                    included_columns,
                    tablespace,
                    options,
                    state,
                ));
            }
            StatementFact::CreatePolicy {
                name,
                table,
                permissive,
                command,
                roles,
                using_columns,
                check_columns,
                using_always_true,
                check_always_true,
                semantics_complete,
            } => {
                mutations.push(Self::resolve_create_policy(
                    name,
                    table,
                    *permissive,
                    command,
                    roles,
                    using_columns,
                    check_columns,
                    *using_always_true,
                    *check_always_true,
                    *semantics_complete,
                    state,
                ));
            }
            StatementFact::AlterPolicy(fact) => {
                mutations.push(Self::resolve_alter_policy(fact, state));
            }
            StatementFact::DropPolicy {
                name,
                table,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_policy(
                    name, table, *if_exists, *cascade, state,
                ));
            }
            StatementFact::CreateRule(fact) => {
                mutations.push(Self::resolve_create_rule(fact, state));
            }
            StatementFact::AlterRule(fact) => {
                mutations.push(Self::resolve_alter_rule(fact, state));
            }
            StatementFact::DropRule(fact) => {
                mutations.push(Self::resolve_drop_rule(fact, state));
            }
            StatementFact::CreateTrigger {
                name,
                table,
                function,
                row_level,
                is_constraint,
                timing_event_mask,
                or_replace,
                update_of_columns,
                when_columns,
                when_uses_old,
                when_uses_new,
                has_old_table,
                has_new_table,
            } => {
                mutations.push(Self::resolve_create_trigger(
                    name,
                    table,
                    function,
                    *row_level,
                    *is_constraint,
                    *timing_event_mask,
                    *or_replace,
                    update_of_columns,
                    when_columns,
                    *when_uses_old,
                    *when_uses_new,
                    *has_old_table,
                    *has_new_table,
                    state,
                ));
            }
            StatementFact::DropTrigger {
                name,
                table,
                if_exists,
            } => {
                mutations.push(Self::resolve_drop_trigger(name, table, *if_exists, state));
            }
            StatementFact::AlterTrigger {
                name,
                table,
                action,
            } => mutations.push(Self::resolve_alter_trigger(name, table, action, state)),
            StatementFact::AlterIndex {
                name,
                if_exists,
                actions,
            } => {
                mutations.push(Self::resolve_alter_index(name, *if_exists, actions, state));
            }
            StatementFact::AlterIndexAllInTablespace {
                source_tablespace,
                target_tablespace,
            } => mutations.push(Mutation::AlterIndexAllInTablespace(
                crate::_internal::analysis::mutations::AlterIndexAllInTablespaceMutation {
                    source_tablespace: source_tablespace.resolve(),
                    target_tablespace: target_tablespace.resolve(),
                },
            )),
            StatementFact::CreateType(create_type) => {
                mutations.push(Self::resolve_create_type(create_type, state));
            }
            StatementFact::AlterType(alter_type) => {
                mutations.extend(Self::resolve_alter_type(alter_type, state));
            }
            StatementFact::CreateExtension(create) => {
                mutations.push(Self::resolve_create_extension(create));
            }
            StatementFact::AlterExtension(alter) => {
                mutations.push(Self::resolve_alter_extension(alter, state));
            }
            StatementFact::DropExtension(drop) => {
                mutations.push(Self::resolve_drop_extension(
                    &drop.names,
                    drop.if_exists,
                    drop.cascade,
                ));
            }
            StatementFact::CreateDomain(create) => {
                mutations.push(Self::resolve_create_domain(create, state));
            }
            StatementFact::AlterDomain { name, action } => {
                mutations.push(Self::resolve_alter_domain(name, action, state));
            }
            StatementFact::DropDomain {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_domain(
                    names, *if_exists, *cascade, state,
                ));
            }
            StatementFact::DropType {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_type(names, *if_exists, *cascade, state));
            }
            StatementFact::CreateSequence {
                name,
                if_not_exists,
                owned_by,
                persistence,
                options,
            } => {
                mutations.push(Self::resolve_create_sequence(
                    name,
                    *if_not_exists,
                    owned_by,
                    persistence,
                    options,
                    state,
                ));
            }
            StatementFact::AlterSequence {
                name,
                if_exists,
                options,
                action,
            } => {
                mutations.push(Self::resolve_alter_sequence(
                    name,
                    *if_exists,
                    options,
                    action.as_ref(),
                    state,
                ));
            }
            StatementFact::DropSequence {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_sequence(
                    names, *if_exists, *cascade, state,
                ));
            }
            StatementFact::AlterTable {
                name,
                only,
                if_exists,
                actions,
            } => {
                mutations.extend(Self::resolve_alter_table(
                    name, *only, *if_exists, actions, state,
                ));
            }
            StatementFact::DropTable {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_table(names, *if_exists, *cascade, state));
            }
            StatementFact::DropView {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_view(names, *if_exists, *cascade, state));
            }
            StatementFact::DropMaterializedView {
                names,
                if_exists,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_materialized_view(
                    names, *if_exists, *cascade, state,
                ));
            }
            StatementFact::DropIndex {
                names,
                if_exists,
                concurrently,
                cascade,
            } => {
                mutations.push(Self::resolve_drop_indexes(
                    names,
                    *if_exists,
                    *concurrently,
                    *cascade,
                    state,
                ));
            }
            StatementFact::Lock {
                targets,
                mode,
                nowait,
            } => mutations.push(Self::resolve_lock(targets, *mode, *nowait, state)),
            StatementFact::Truncate {
                targets,
                cascade,
                restart_identity,
            } => mutations.push(Self::resolve_truncate(
                targets,
                *cascade,
                *restart_identity,
                state,
            )),
            StatementFact::SetSearchPath { target, local } => {
                mutations.push(Self::resolve_search_path(target, *local))
            }
            StatementFact::SetTimeout {
                setting,
                value,
                local,
            } => mutations.push(Self::resolve_timeout(*setting, value, *local)),
            StatementFact::ResetSettings { target } => {
                mutations.push(Mutation::ResetSettings(*target))
            }
            StatementFact::BeginTransaction { read_only } => {
                mutations.push(Mutation::BeginTransaction);
                if *read_only {
                    mutations.push(Mutation::SetTransactionMode {
                        read_only: Some(true),
                    });
                }
            }
            StatementFact::CommitTransaction => mutations.push(Mutation::CommitTransaction),
            StatementFact::CommitAndChain => mutations.push(Mutation::CommitAndChain),
            StatementFact::RollbackTransaction => mutations.push(Mutation::RollbackTransaction),
            StatementFact::RollbackAndChain => mutations.push(Mutation::RollbackAndChain),
            StatementFact::RollbackToSavepoint { name } => {
                mutations.push(Self::resolve_rollback_to_savepoint(name))
            }
            StatementFact::Savepoint { name } => mutations.push(Self::resolve_savepoint(name)),
            StatementFact::ReleaseSavepoint { name } => {
                mutations.push(Self::resolve_release_savepoint(name))
            }
            StatementFact::PrepareTransaction { .. } => {
                mutations.push(Mutation::Opaque(OpaqueMutation::PrepareTransaction))
            }
            StatementFact::SetTransaction { read_only } => {
                if read_only.is_some() {
                    mutations.push(Mutation::SetTransactionMode {
                        read_only: *read_only,
                    });
                } else {
                    mutations.push(Mutation::Opaque(OpaqueMutation::SetTransaction));
                }
            }
            StatementFact::Discard { all } => {
                mutations.push(Mutation::Discard { all: *all });
            }
            StatementFact::SetConstraints => {
                mutations.push(Mutation::Opaque(OpaqueMutation::SetConstraints))
            }
            StatementFact::OpaqueBlock => mutations.push(Mutation::Opaque(OpaqueMutation::DoBlock)),
            StatementFact::Sleep { function } => mutations.push(Mutation::Sleep {
                function: function.clone(),
            }),
            StatementFact::Execute => mutations.push(Mutation::Opaque(OpaqueMutation::Execute)),
            StatementFact::Vacuum {
                relations,
                is_full,
                only_database_stats,
                invalid_option,
            } => {
                if relations.is_empty() {
                    mutations.push(Self::resolve_vacuum(
                        None,
                        *is_full,
                        *only_database_stats,
                        invalid_option.clone(),
                        state,
                    ));
                } else {
                    for rel in relations {
                        mutations.push(Self::resolve_vacuum(
                            Some(rel),
                            *is_full,
                            *only_database_stats,
                            invalid_option.clone(),
                            state,
                        ));
                    }
                }
            }
            StatementFact::Repack {
                relations,
                concurrently,
                using_index,
                invalid_option,
            } => {
                let resolved_idx = using_index
                    .as_ref()
                    .map(|idx| Self::resolve_relation_lookup_name(idx, state));
                if relations.is_empty() {
                    mutations.push(Mutation::Repack {
                        table_id: None,
                        concurrently: *concurrently,
                        using_index: resolved_idx,
                        invalid_option: invalid_option.clone(),
                    });
                } else {
                    for rel in relations {
                        mutations.push(Mutation::Repack {
                            table_id: Some(Self::resolve_relation_lookup_name(rel, state)),
                            concurrently: *concurrently,
                            using_index: resolved_idx.clone(),
                            invalid_option: invalid_option.clone(),
                        });
                    }
                }
            }
            StatementFact::Wait => {
                mutations.push(Mutation::Wait);
            }
            StatementFact::ValidateGuc { name, value } => {
                mutations.push(Mutation::ValidateGuc {
                    name: name.clone(),
                    value: value.clone(),
                });
            }
            StatementFact::CreateFunction(f) => {
                mutations.push(Self::resolve_create_function(f, state));
            }
            StatementFact::AlterFunction(f) => {
                mutations.push(Self::resolve_alter_function(f, state));
            }
            StatementFact::DropFunction(f) => {
                mutations.push(Self::resolve_drop_function(f, state));
            }
            StatementFact::CreateProcedure(p) => {
                mutations.push(Self::resolve_create_procedure(p, state));
            }
            StatementFact::AlterProcedure(p) => {
                mutations.push(Self::resolve_alter_procedure(p, state));
            }
            StatementFact::DropProcedure(p) => {
                mutations.push(Self::resolve_drop_procedure(p, state));
            }
            StatementFact::CreateAggregate(a) => {
                mutations.push(Self::resolve_create_aggregate(a, state));
            }
            StatementFact::AlterAggregate(a) => {
                mutations.push(Self::resolve_alter_aggregate(a, state));
            }
            StatementFact::DropAggregate(a) => {
                mutations.push(Self::resolve_drop_aggregate(a, state));
            }
            StatementFact::AlterRoutine(r) => {
                mutations.push(Self::resolve_alter_routine(r, state));
            }
            StatementFact::DropRoutine(r) => {
                mutations.push(Self::resolve_drop_routine(r, state));
            }
            StatementFact::CreateCast(c) => {
                mutations.push(Self::resolve_create_cast(c, state));
            }
            StatementFact::DropCast(c) => {
                mutations.push(Self::resolve_drop_cast(c, state));
            }
            StatementFact::CreateStatistics(s) => {
                mutations.push(Self::resolve_create_statistics(s, state));
            }
            StatementFact::AlterStatistics(s) => {
                mutations.push(Self::resolve_alter_statistics(s, state));
            }
            StatementFact::DropStatistics(s) => {
                mutations.push(Self::resolve_drop_statistics(s, state));
            }
            StatementFact::Analyze(a) => {
                mutations.push(Self::resolve_analyze(a, state));
            }
            StatementFact::CreatePublication(p) => {
                mutations.push(Self::resolve_create_publication(p, state));
            }
            StatementFact::AlterPublication(p) => {
                mutations.push(Self::resolve_alter_publication(p, state));
            }
            StatementFact::DropPublication(p) => {
                mutations.push(Self::resolve_drop_publication(p));
            }
            StatementFact::CreateSubscription(s) => {
                mutations.push(Self::resolve_create_subscription(s));
            }
            StatementFact::AlterSubscription(s) => {
                mutations.push(Self::resolve_alter_subscription(s));
            }
            StatementFact::DropSubscription(s) => {
                mutations.push(Self::resolve_drop_subscription(s));
            }
            StatementFact::CreateRole(r) => {
                mutations.push(Self::resolve_create_role(r));
            }
            StatementFact::AlterRole(r) => {
                mutations.push(Self::resolve_alter_role(r));
            }
            StatementFact::DropRole(r) => {
                mutations.push(Self::resolve_drop_role(r));
            }
            StatementFact::Grant(g) => {
                mutations.push(Self::resolve_grant(g, state));
            }
            StatementFact::Revoke(r) => {
                mutations.push(Self::resolve_revoke(r, state));
            }
            StatementFact::CreateDatabase(d) => {
                mutations.push(Self::resolve_create_database(d));
            }
            StatementFact::AlterDatabase(d) => {
                mutations.push(Self::resolve_alter_database(d));
            }
            StatementFact::DropDatabase(d) => {
                mutations.push(Self::resolve_drop_database(d));
            }
            StatementFact::SetRole {
                role,
                local,
                is_session_auth,
            } => {
                mutations.push(Self::resolve_set_role(role, *local, *is_session_auth));
            }
            StatementFact::AlterDefaultPrivileges(fact) => {
                mutations.push(Self::resolve_alter_default_privileges(fact));
            }
            StatementFact::ReassignOwned(fact) => {
                mutations.push(Self::resolve_reassign_owned(fact));
            }
            StatementFact::DropOwned(fact) => {
                mutations.push(Self::resolve_drop_owned(fact));
            }
            StatementFact::CreateAccessMethod(fact) => {
                mutations.push(Self::resolve_create_access_method(fact, state));
            }
            StatementFact::DropAccessMethod(fact) => {
                mutations.push(Self::resolve_drop_access_method(fact));
            }
            StatementFact::CreateTablespace(fact) => {
                mutations.push(Self::resolve_create_tablespace(fact));
            }
            StatementFact::AlterTablespace(fact) => {
                mutations.push(Self::resolve_alter_tablespace(fact));
            }
            StatementFact::DropTablespace(fact) => {
                mutations.push(Self::resolve_drop_tablespace(fact));
            }
            StatementFact::Cluster(fact) => {
                mutations.push(Self::resolve_cluster(fact, state));
            }
            StatementFact::CreateEventTrigger(fact) => {
                mutations.push(Self::resolve_create_event_trigger(fact, state));
            }
            StatementFact::AlterEventTrigger(fact) => {
                mutations.push(Self::resolve_alter_event_trigger(fact));
            }
            StatementFact::DropEventTrigger(fact) => {
                mutations.push(Self::resolve_drop_event_trigger(fact));
            }
            StatementFact::AlterSystem(fact) => {
                mutations.push(Self::resolve_alter_system(fact));
            }
            StatementFact::Copy(copy) => {
                for query_stmt in &copy.query_stmt {
                    mutations.extend(Self::resolve(query_stmt, state));
                }
                let target_id = copy
                    .target
                    .as_ref()
                    .map(|t| Self::resolve_relation_lookup_name(t, state));
                mutations.push(Mutation::Copy(
                    crate::_internal::analysis::mutations::CopyMutation {
                        target_id,
                        columns: copy.columns.clone(),
                        is_from: copy.is_from,
                        has_where: copy.has_where,
                        is_query: copy.is_query,
                        freeze: copy.freeze,
                        format: copy.format.clone(),
                        on_error: copy.on_error.clone(),
                        reject_limit: copy.reject_limit.clone(),
                        header: copy.header.clone(),
                        force_array: copy.force_array,
                        where_system_columns: copy.where_system_columns.clone(),
                    },
                ));
            }
            StatementFact::Call(call) => {
                mutations.push(Mutation::Call(
                    crate::_internal::analysis::mutations::CallMutation {
                        schema: call.name.schema.as_ref().map(|s| s.resolve()),
                        name: call.name.name.resolve(),
                        arg_count: call.arg_count,
                    },
                ));
            }
            StatementFact::Explain(explain) => {
                if explain.is_analyze && !explain.inner.is_empty() {
                    for inner in &explain.inner {
                        mutations.extend(Self::resolve(inner, state));
                    }
                } else {
                    mutations.push(Mutation::Explain(
                        crate::_internal::analysis::mutations::ExplainMutation {
                            is_analyze: explain.is_analyze,
                        },
                    ));
                }
            }
            StatementFact::Prepare(prep) => {
                let mut body = Vec::new();
                for inner in &prep.stmt {
                    body.extend(Self::resolve(inner, state));
                }
                let query_relations = prep
                    .query_relations
                    .iter()
                    .map(|rel| Self::resolve_relation_lookup_name(rel, state))
                    .collect();
                let query_columns =
                    Self::resolve_view_column_dependencies(&prep.query_columns, state);
                mutations.push(Mutation::Prepare(
                    crate::_internal::analysis::mutations::PrepareMutation {
                        name: prep.name.clone(),
                        body,
                        query_relations,
                        query_columns,
                    },
                ));
            }
            StatementFact::Deallocate(dealloc) => {
                mutations.push(Mutation::Deallocate(
                    crate::_internal::analysis::mutations::DeallocateMutation {
                        name: dealloc.name.clone(),
                    },
                ));
            }
            StatementFact::Dml(dml) => {
                for single in dml.cte_dml_facts.iter().chain(std::iter::once(dml)) {
                    let target_id = Self::resolve_relation_lookup_name(&single.target, state);
                    let mut referenced_columns = Vec::new();
                    for (idx, r) in single.referenced_relations.iter().enumerate() {
                        let Some(col) = &r.column else {
                            continue;
                        };
                        if col == "\0*" {
                            continue;
                        }
                        let rel_id = if r.relation.name.resolve() == "\0unknown_source" {
                            ObjectId::new("", "\0unknown_source")
                        } else {
                            Self::resolve_relation_lookup_name(&r.relation, state)
                        };
                        if let Some(raw_stripped) = col.strip_prefix("\0?*") {
                            let stripped = match raw_stripped.split_once(':') {
                                Some((prefix, rest))
                                    if !prefix.is_empty()
                                        && prefix.chars().all(|c| c.is_ascii_digit()) =>
                                {
                                    rest
                                }
                                _ => raw_stripped,
                            };
                            if stripped.starts_with("\0@") {
                                continue;
                            }
                            if let Some((written, offset_rest)) = stripped.split_once("\0>") {
                                if let Some((offset_str, target_col)) = offset_rest.split_once(':')
                                    && let Ok(offset) = offset_str.parse::<usize>()
                                {
                                    let rel_out = if state.relation_columns_complete(&rel_id) {
                                        let visible =
                                            state.relation_columns(&rel_id).is_some_and(|cols| {
                                                cols.iter()
                                                    .skip(offset)
                                                    .any(|c| c.name == target_col)
                                            });
                                        if visible {
                                            ObjectId::new("", "\0alias_matched")
                                        } else {
                                            ObjectId::new("", "\0alias_hidden")
                                        }
                                    } else {
                                        rel_id
                                    };
                                    referenced_columns.push(
                                        crate::_internal::analysis::mutations::DmlReferencedColumnMutation {
                                            relation: rel_out,
                                            column: written.to_string(),
                                            candidate_group: Some(idx),
                                            shadowable: false,
                                        },
                                    );
                                }
                                continue;
                            }
                            let (written_col, resolved_ok) =
                                if let Some((written, pos_str)) = stripped.split_once("\0@") {
                                    let ok = pos_str.parse::<usize>().ok().is_some_and(|pos| {
                                        if state.relation_columns_complete(&rel_id) {
                                            state
                                                .relation_columns(&rel_id)
                                                .is_some_and(|cols| pos < cols.len())
                                        } else {
                                            true
                                        }
                                    });
                                    (written, ok)
                                } else {
                                    (stripped, true)
                                };
                            if resolved_ok {
                                referenced_columns.push(
                                    crate::_internal::analysis::mutations::DmlReferencedColumnMutation {
                                        relation: if stripped.contains("\0@")
                                            && state.relation_columns_complete(&rel_id)
                                        {
                                            ObjectId::new("", "\0alias_matched")
                                        } else {
                                            rel_id
                                        },
                                        column: written_col.to_string(),
                                        candidate_group: Some(idx),
                                        shadowable: false,
                                    },
                                );
                            }
                        } else if let Some(stripped) = col.strip_prefix("\0?~") {
                            let resolved_col = if let Some(pos_str) = stripped.strip_prefix("\0@") {
                                pos_str
                                    .parse::<usize>()
                                    .ok()
                                    .and_then(|pos| {
                                        state
                                            .relation_columns(&rel_id)
                                            .and_then(|cols| cols.get(pos))
                                            .map(|c| c.name.clone())
                                    })
                                    .unwrap_or_else(|| stripped.to_string())
                            } else if let Some(offset_rest) = stripped.strip_prefix("\0>") {
                                offset_rest
                                    .split_once(':')
                                    .map(|(_, c)| c.to_string())
                                    .unwrap_or_else(|| stripped.to_string())
                            } else {
                                stripped.to_string()
                            };
                            referenced_columns.push(
                                crate::_internal::analysis::mutations::DmlReferencedColumnMutation {
                                    relation: rel_id,
                                    column: resolved_col,
                                    candidate_group: None,
                                    shadowable: true,
                                },
                            );
                        } else if let Some(pos_str) = col.strip_prefix("\0@") {
                            if let Ok(pos) = pos_str.parse::<usize>()
                                && state.relation_columns_complete(&rel_id)
                                && let Some(cols) = state.relation_columns(&rel_id)
                            {
                                let mapped = cols
                                    .get(pos)
                                    .map(|c| c.name.clone())
                                    .unwrap_or_else(|| format!("__out_of_range_alias_{pos}__"));
                                referenced_columns.push(
                                    crate::_internal::analysis::mutations::DmlReferencedColumnMutation {
                                        relation: rel_id,
                                        column: mapped,
                                        candidate_group: None,
                                        shadowable: false,
                                    },
                                );
                            }
                        } else if let Some(offset_rest) = col.strip_prefix("\0>") {
                            if let Some((offset_str, target_col)) = offset_rest.split_once(':')
                                && let Ok(offset) = offset_str.parse::<usize>()
                                && state.relation_columns_complete(&rel_id)
                                && let Some(cols) = state.relation_columns(&rel_id)
                            {
                                let mapped =
                                    if cols.iter().skip(offset).any(|c| c.name == target_col)
                                        || matches!(
                                            target_col,
                                            "ctid" | "xmin" | "xmax" | "cmin" | "cmax" | "tableoid"
                                        )
                                    {
                                        target_col.to_string()
                                    } else {
                                        format!("__hidden_by_alias_{target_col}__")
                                    };
                                referenced_columns.push(
                                    crate::_internal::analysis::mutations::DmlReferencedColumnMutation {
                                        relation: rel_id,
                                        column: mapped,
                                        candidate_group: None,
                                        shadowable: false,
                                    },
                                );
                            }
                        } else {
                            referenced_columns.push(
                                crate::_internal::analysis::mutations::DmlReferencedColumnMutation {
                                    relation: rel_id,
                                    column: col.clone(),
                                    candidate_group: None,
                                    shadowable: false,
                                },
                            );
                        }
                    }
                    let non_target_from_rels: Vec<ObjectId> = single
                        .referenced_relations
                        .iter()
                        .filter_map(|r| {
                            if r.relation.name.resolve() == "\0unknown_source" {
                                None
                            } else {
                                let rid = Self::resolve_relation_lookup_name(&r.relation, state);
                                (rid != target_id).then_some(rid)
                            }
                        })
                        .collect();
                    let mut predicate_target_columns = Vec::new();
                    for raw_col in &single.predicate_target_columns {
                        if let Some(unqual_col) = raw_col.strip_prefix("\0?u:") {
                            let from_has_col = non_target_from_rels.iter().any(|rid| {
                                state
                                    .relation_columns(rid)
                                    .is_some_and(|cols| cols.iter().any(|c| c.name == unqual_col))
                            });
                            let include = if state.relation_columns_complete(&target_id) {
                                let target_has_col = state
                                    .relation_columns(&target_id)
                                    .is_some_and(|cols| cols.iter().any(|c| c.name == unqual_col));
                                target_has_col && !from_has_col
                            } else {
                                !from_has_col
                            };
                            if include
                                && !predicate_target_columns.contains(&unqual_col.to_string())
                            {
                                predicate_target_columns.push(unqual_col.to_string());
                            }
                        } else if !predicate_target_columns.contains(raw_col) {
                            predicate_target_columns.push(raw_col.clone());
                        }
                    }
                    mutations.push(Mutation::Dml(
                        crate::_internal::analysis::mutations::DmlMutation {
                            kind: single.kind,
                            target_id,
                            only: single.only,
                            target_is_cte: single.target_is_cte,
                            explicit_target_columns: single.explicit_target_columns.clone(),
                            insert_source: single.insert_source.clone(),
                            insert_source_relations: match &single.insert_source {
                                Some(
                                    crate::_internal::analysis::facts::DmlInsertSourceFact::Select {
                                        source_relations,
                                        ..
                                    },
                                ) => source_relations
                                    .iter()
                                    .map(|qn| Self::resolve_relation_lookup_name(qn, state))
                                    .collect(),
                                _ => Vec::new(),
                            },
                            overriding: single.overriding,
                            on_conflict: single.on_conflict.clone(),
                            assignments: single.assignments.clone(),
                            merge_actions: single.merge_actions.clone(),
                            has_where: single.has_where,
                            where_is_const_false: single.where_is_const_false,
                            where_expr_ir: single.where_expr_ir.clone(),
                            has_from_or_using: single.has_from_or_using,
                            predicate_target_columns,
                            referenced_columns,
                            has_returning: single.has_returning,
                            has_merge_not_matched_by_source: single.has_merge_not_matched_by_source,
                            has_nonzero_offset: single.has_nonzero_offset,
                        },
                    ));
                }
            }
            StatementFact::CreateLanguage(f) => {
                mutations.push(Mutation::CreateLanguage(f.clone()));
            }
            StatementFact::AlterLanguage(f) => {
                mutations.push(Mutation::AlterLanguage(f.clone()));
            }
            StatementFact::DropLanguage(f) => {
                mutations.push(Mutation::DropLanguage(f.clone()));
            }
            StatementFact::CreateTransform(f) => {
                mutations.push(Mutation::CreateTransform(f.clone()));
            }
            StatementFact::DropTransform(f) => {
                mutations.push(Mutation::DropTransform(f.clone()));
            }
            StatementFact::CreateOperator(f) => {
                mutations.push(Mutation::CreateOperator(f.clone()));
            }
            StatementFact::AlterOperator(f) => {
                mutations.push(Mutation::AlterOperator(f.clone()));
            }
            StatementFact::DropOperator(f) => {
                mutations.push(Mutation::DropOperator(f.clone()));
            }
            StatementFact::CreateOperatorFamily(f) => {
                mutations.push(Mutation::CreateOperatorFamily(f.clone()));
            }
            StatementFact::AlterOperatorFamily(f) => {
                mutations.push(Mutation::AlterOperatorFamily(f.clone()));
            }
            StatementFact::DropOperatorFamily(f) => {
                mutations.push(Mutation::DropOperatorFamily(f.clone()));
            }
            StatementFact::CreateOperatorClass(f) => {
                mutations.push(Mutation::CreateOperatorClass(f.clone()));
            }
            StatementFact::AlterOperatorClass(f) => {
                mutations.push(Mutation::AlterOperatorClass(f.clone()));
            }
            StatementFact::DropOperatorClass(f) => {
                mutations.push(Mutation::DropOperatorClass(f.clone()));
            }
            StatementFact::CreateCollation(f) => {
                mutations.push(Mutation::CreateCollation(f.clone()));
            }
            StatementFact::AlterCollation(f) => {
                mutations.push(Mutation::AlterCollation(f.clone()));
            }
            StatementFact::DropCollation(f) => {
                mutations.push(Mutation::DropCollation(f.clone()));
            }
            StatementFact::CreateConversion(f) => {
                mutations.push(Mutation::CreateConversion(f.clone()));
            }
            StatementFact::AlterConversion(f) => {
                mutations.push(Mutation::AlterConversion(f.clone()));
            }
            StatementFact::DropConversion(f) => {
                mutations.push(Mutation::DropConversion(f.clone()));
            }
            StatementFact::CreateTextSearch(f) => {
                mutations.push(Mutation::CreateTextSearch(f.clone()));
            }
            StatementFact::AlterTextSearch(f) => {
                mutations.push(Mutation::AlterTextSearch(f.clone()));
            }
            StatementFact::DropTextSearch(f) => {
                mutations.push(Mutation::DropTextSearch(f.clone()));
            }
            StatementFact::CreateForeignDataWrapper(f) => {
                mutations.push(Mutation::CreateForeignDataWrapper(f.clone()));
            }
            StatementFact::AlterForeignDataWrapper(f) => {
                mutations.push(Mutation::AlterForeignDataWrapper(f.clone()));
            }
            StatementFact::DropForeignDataWrapper(f) => {
                mutations.push(Mutation::DropForeignDataWrapper(f.clone()));
            }
            StatementFact::CreateServer(f) => {
                mutations.push(Mutation::CreateServer(f.clone()));
            }
            StatementFact::AlterServer(f) => {
                mutations.push(Mutation::AlterServer(f.clone()));
            }
            StatementFact::DropServer(f) => {
                mutations.push(Mutation::DropServer(f.clone()));
            }
            StatementFact::CreateUserMapping(f) => {
                mutations.push(Mutation::CreateUserMapping(f.clone()));
            }
            StatementFact::AlterUserMapping(f) => {
                mutations.push(Mutation::AlterUserMapping(f.clone()));
            }
            StatementFact::DropUserMapping(f) => {
                mutations.push(Mutation::DropUserMapping(f.clone()));
            }
            StatementFact::CreateForeignTable(f) => {
                let table_mut = Self::resolve_create_table(
                    &f.name,
                    f.if_not_exists,
                    false,
                    false,
                    &crate::_internal::analysis::facts::PersistenceFact::Permanent,
                    None,
                    &f.columns,
                    &f.foreign_keys,
                    &f.table_constraints,
                    &None,
                    &[],
                    &None,
                    &f.partition_of,
                    &f.partition_bound,
                    &f.inherits,
                    &f.like_sources,
                    &None,
                    &None,
                    &[],
                    false,
                    &None,
                    &None,
                    &[],
                    state,
                );
                mutations.push(Mutation::CreateForeignTable {
                    table: Box::new(table_mut),
                    server_name: f.server_name.clone(),
                });
            }
            StatementFact::AlterForeignTable(f) => {
                let target = Self::resolve_relation_lookup_name(&f.name, state);
                mutations.push(Mutation::AlterForeignTable {
                    target,
                    if_exists: f.if_exists,
                    has_unsupported_action: f.has_unsupported_action,
                });
                if !f.actions.is_empty() {
                    mutations.extend(Self::resolve_alter_table(
                        &f.name,
                        f.only,
                        f.if_exists,
                        &f.actions,
                        state,
                    ));
                }
            }
            StatementFact::DropForeignTable(f) => {
                let targets = f
                    .names
                    .iter()
                    .map(|n| Self::resolve_relation_lookup_name(n, state))
                    .collect();
                mutations.push(Mutation::DropForeignTable {
                    targets,
                    if_exists: f.if_exists,
                    cascade: f.cascade,
                });
            }
            StatementFact::ImportForeignSchema(f) => {
                mutations.push(Mutation::ImportForeignSchema(f.clone()));
            }
        }
        debug_assert!(
            !mutations.is_empty(),
            "a recognized statement must produce at least one mutation; \
             a statement that changes nothing modeled needs NoStateChange"
        );
        mutations
    }
}
