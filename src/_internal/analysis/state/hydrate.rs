//! Baseline catalog cache hydration into [`AnalysisState`].
//!
//! Loads synchronized schemas, relations, columns, constraints, indexes, sequences, types,
//! routines, roles, privileges, publications, extensions, casts, and dependency edges from
//! [`crate::_internal::db::cache::DbCache`] into the state machine before migration replay begins.

use super::*;

impl AnalysisState {
    /// Hydrate namespace presence independently from the state families that
    /// occupy those namespaces. Relationship records may legitimately retain
    /// an out-of-scope endpoint, so every typed identity contributes schema
    /// evidence before any transition resolver runs.
    pub(super) fn hydrate_schema_overlays(cache: &DbCache) -> HashMap<String, SchemaOverlay> {
        let mut schemas: HashMap<String, SchemaOverlay> = cache
            .schemas
            .iter()
            .map(|(name, schema)| (name.clone(), SchemaOverlay::Present(schema.clone())))
            .collect();
        let inferred_schema_owner = ObjectId::new(
            "",
            cache.metadata.source_role.as_deref().unwrap_or("postgres"),
        );
        let mut add_schema = |name: &str| {
            schemas.entry(name.to_owned()).or_insert_with(|| {
                SchemaOverlay::Present(crate::_internal::model::schema::SchemaState {
                    name: name.to_owned(),
                    owner: inferred_schema_owner.clone(),
                    generation: 0,
                })
            });
        };

        // Effective cached search-path entries and modeled objects are direct
        // evidence that their namespaces existed at synchronization time.
        for name in cache
            .relations
            .keys()
            .map(|id| id.schema.as_str())
            .chain(cache.types.keys().map(|id| id.schema.as_str()))
            .chain(cache.functions.keys().map(|id| id.schema.as_str()))
            .chain(cache.sequences.keys().map(|id| id.schema.as_str()))
            .chain(
                cache
                    .foreign_keys
                    .iter()
                    .flat_map(|fk| [&fk.from_table, &fk.to_table])
                    .map(|id| id.schema.as_str()),
            )
            .chain(
                cache
                    .indexes
                    .iter()
                    .flat_map(|index| [&index.index_id, &index.table_id])
                    .map(|id| id.schema.as_str()),
            )
            .chain(
                cache
                    .dependencies
                    .iter()
                    .flat_map(|dependency| [&dependency.dependent, &dependency.referenced])
                    .map(|id| id.schema.as_str()),
            )
            .chain(
                cache
                    .inheritances
                    .iter()
                    .flat_map(|inheritance| [&inheritance.child, &inheritance.parent])
                    .map(|id| id.schema.as_str()),
            )
            .chain(
                cache
                    .triggers
                    .iter()
                    .map(|trigger| trigger.table_id.schema.as_str()),
            )
            .chain(
                cache
                    .constraints
                    .iter()
                    .map(|constraint| constraint.table_id.schema.as_str()),
            )
            .chain(
                cache
                    .publication_rel_columns
                    .keys()
                    .map(|(_, table_id)| table_id.schema.as_str()),
            )
            .chain(
                cache
                    .subscription_relations
                    .values()
                    .flatten()
                    .map(|rel| rel.relation.schema.as_str()),
            )
            .chain(
                cache
                    .constraint_keys
                    .iter()
                    .map(|key| key.table_id.schema.as_str()),
            )
            .chain(
                cache
                    .constraint_dependencies
                    .iter()
                    .map(|dependency| dependency.table_id.schema.as_str()),
            )
            .chain(
                cache
                    .generated_column_dependencies
                    .iter()
                    .map(|dependency| dependency.table_id.schema.as_str()),
            )
            .chain(
                cache
                    .default_sequence_dependencies
                    .iter()
                    .flat_map(|dependency| [&dependency.table_id, &dependency.sequence_id])
                    .map(|id| id.schema.as_str()),
            )
        {
            add_schema(name);
        }

        // Publication membership can retain an explicitly named table or
        // schema even when the corresponding relation rows are out of scope.
        for publication in cache.publications.values() {
            if let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
                &publication.scope
            {
                for object in objects {
                    let schema = match object {
                        crate::_internal::analysis::facts::PublicationObjectFact::Table { name, .. } => {
                            name.schema.as_ref().map(|schema| schema.resolve())
                        }
                        crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                            schema,
                            ..
                        } => Some(schema.clone()),
                        _ => None,
                    };
                    if let Some(schema) = schema {
                        add_schema(&schema);
                    }
                }
            }
        }
        if cache.schemas.is_empty() && cache.metadata.schemas.is_none() {
            for name in &cache.search_path {
                add_schema(name);
            }
        }
        schemas
    }

    /// Resolve cached column and type references against the catalog.
    pub(super) fn hydrate_relation_type_overlays(
        cache: &mut DbCache,
        search_path: &[SearchPathEntry],
    ) -> HydratedRelationTypes {
        let cached_relations = std::mem::take(&mut cache.relations);
        let mut relations = HashMap::with_capacity(cached_relations.len());
        let mut baseline_relations = HashSet::with_capacity(cached_relations.len());
        let mut baseline_fk_dependencies = HashSet::new();
        for (id, mut hydrated_rel) in cached_relations {
            if hydrated_rel.is_fk_dependency {
                baseline_fk_dependencies.insert(id.clone());
            }
            hydrated_rel.migration_added_columns.clear();
            baseline_relations.insert(id.clone());
            relations.insert(id, RelationOverlay::Present(hydrated_rel));
        }

        let mut types = std::mem::take(&mut cache.types)
            .into_iter()
            .map(|(id, type_state)| (id, TypeOverlay::Present(type_state)))
            .collect::<HashMap<_, _>>();
        let type_catalog = types.clone();
        let row_types: HashSet<_> = relations.keys().cloned().collect();
        for overlay in relations.values_mut() {
            if let RelationOverlay::Present(relation) = overlay {
                for column in &mut relation.columns {
                    column.type_id = column.data_type.as_deref().and_then(|raw| {
                        Self::resolve_type_reference_from_catalog(
                            raw,
                            &type_catalog,
                            search_path,
                            |id| row_types.contains(id),
                        )
                    });
                }
            }
        }
        for overlay in types.values_mut() {
            if let TypeOverlay::Present(TypeState { kind, .. }) = overlay {
                match kind {
                    TypeKind::Domain {
                        base_type,
                        base_type_id,
                        ..
                    } => {
                        *base_type_id = Self::resolve_type_reference_from_catalog(
                            base_type,
                            &type_catalog,
                            search_path,
                            |id| row_types.contains(id),
                        );
                    }
                    TypeKind::Composite { fields } => {
                        for field in fields {
                            field.data_type_id = Self::resolve_type_reference_from_catalog(
                                &field.data_type,
                                &type_catalog,
                                search_path,
                                |id| row_types.contains(id),
                            );
                        }
                    }
                    TypeKind::Range {
                        subtype,
                        subtype_id,
                        ..
                    } => {
                        if let Some(subtype) = subtype {
                            *subtype_id = Self::resolve_type_reference_from_catalog(
                                subtype,
                                &type_catalog,
                                search_path,
                                |id| row_types.contains(id),
                            );
                        }
                    }
                    TypeKind::Enum { .. } | TypeKind::Base { .. } | TypeKind::Multirange { .. } => {
                    }
                }
            }
        }
        HydratedRelationTypes {
            relations,
            baseline_relations,
            baseline_fk_dependencies,
            types,
        }
    }

    /// Build the starting state from a synchronized cache. Availability is
    /// explicit because an empty cache can be valid; search path and role
    /// context are preserved for accurate name resolution.
    pub(crate) fn with_baseline(mut cache: DbCache, baseline_available: bool) -> Self {
        // Hydrate schema overlays before moving per-family maps out of `cache`.
        let schemas = Self::hydrate_schema_overlays(&cache);
        let baseline_coverage = std::mem::take(&mut cache.coverage);
        let baseline_boundary_queries_complete =
            baseline_available && cache.metadata.boundary_queries_complete;
        let baseline_routine_dependencies_complete = cache.routine_dependencies_complete;
        let baseline_statistics_routines = std::mem::take(&mut cache.statistics_routines);
        let source_lock_timeout =
            baseline_available.then_some(cache.metadata.source_lock_timeout_ms);
        let source_statement_timeout =
            baseline_available.then_some(cache.metadata.source_statement_timeout_ms);
        let default_search_path = std::mem::take(&mut cache.search_path);
        let catalog_search_path = SearchPathEntry::from_catalog_names(&default_search_path);
        // The template must be the path PostgreSQL actually searched. Under a
        // `--schemas` scope the cache's resolved path has already had every
        // out-of-scope entry dropped, so resolving against it would retarget an
        // unqualified name to a schema PostgreSQL never reached first. The raw
        // setting keeps those entries visible, where they become unknown rather
        // than absent. The scope is deliberately not appended here: the template
        // is what `SET search_path TO DEFAULT` restores, and that must be the
        // session's own setting.
        let default_search_path_template = cache
            .metadata
            .source_search_path
            .take()
            .unwrap_or(default_search_path);
        let source_existing_schemas = baseline_available
            .then(|| cache.metadata.source_existing_schemas.take())
            .flatten()
            .map(|schemas| schemas.into_iter().collect::<HashSet<_>>());
        let current_role_known = cache.metadata.source_role.is_some();
        let current_role = cache
            .metadata
            .source_role
            .take()
            .unwrap_or_else(|| "postgres".to_string());
        let session_role_known = cache.metadata.source_session_role.is_some();
        let session_role = cache
            .metadata
            .source_session_role
            .take()
            .unwrap_or_else(|| current_role.clone());
        let authenticated_role = session_role.clone();
        let authenticated_role_known = session_role_known;
        let persistent_current_role = current_role.clone();
        let persistent_current_role_known = current_role_known;
        let persistent_session_role = session_role.clone();
        let persistent_session_role_known = session_role_known;
        // Role catalog completeness is independent from session provenance.
        // A validated programmatic cache may intentionally omit the source
        // session role while still carrying an authoritative cluster-wide
        // role catalog. Conversely, an unavailable baseline must never make
        // its cached rows authoritative merely because provenance is present.
        let roles_known = baseline_available
            && baseline_coverage.has(crate::_internal::db::cache::CatalogFamily::Roles)
            // A hand-built `DbCache::new()` retains the historical broad
            // coverage defaults but has no role rows or provenance. Treat
            // that synthetic empty catalog as unknown; a synchronized
            // PostgreSQL catalog always has at least its authenticated role.
            && (!cache.roles.is_empty() || session_role_known);
        let baseline_schemas: Option<HashSet<String>> = cache
            .metadata
            .schemas
            .take()
            .map(|schemas| schemas.into_iter().collect());
        let HydratedRelationTypes {
            mut relations,
            baseline_relations,
            baseline_fk_dependencies,
            types,
        } = Self::hydrate_relation_type_overlays(&mut cache, &catalog_search_path);
        let mut baseline_indexes = HashSet::new();
        let mut baseline_foreign_keys = HashSet::new();
        let mut incomplete_fk_operator_evidence = false;
        let mut triggers = HashMap::new();
        let mut constraints = HashMap::new();
        let mut graph = DependencyGraph::new();

        let mut sequences = HashMap::with_capacity(cache.sequences.len());
        let mut baseline_sequences = HashSet::with_capacity(cache.sequences.len());
        for (id, sequence) in cache.sequences {
            if let Some((table, column)) = &sequence.owned_by {
                graph.add_edge(DependencyEdge::new(
                    sequence.id.clone(),
                    table.clone(),
                    DependencyKind::SequenceOwnedBy {
                        column: column.clone(),
                    },
                ));
            }
            baseline_sequences.insert(id.clone());
            sequences.insert(id, SequenceOverlay::Present(sequence));
        }
        let extensions = cache
            .extensions
            .into_iter()
            .map(|(name, extension)| {
                (
                    name,
                    crate::_internal::model::extension::ExtensionOverlay::Present(extension),
                )
            })
            .collect();
        let baseline_functions: HashSet<ObjectId> = cache.functions.keys().cloned().collect();
        let baseline_constraints: HashSet<(ObjectId, String)> = cache
            .constraints
            .iter()
            .map(|c| (c.table_id.clone(), c.name.clone()))
            .collect();
        let scoped_external_dependencies = cache.scoped_external_dependencies.into_iter().collect();
        let external_referencing_schemas = cache.external_referencing_schemas.into_iter().collect();

        let type_catalog = types.clone();
        for fk in cache.foreign_keys {
            baseline_foreign_keys.insert((fk.from_table.clone(), fk.constraint_name.clone()));
            let operator_evidence = if fk.has_complete_operator_evidence() {
                Some(
                    crate::_internal::analysis::graph::ForeignKeyOperatorEvidence {
                        pk_fk: fk.pk_fk_equality_operators,
                        pk_pk: fk.pk_pk_equality_operators,
                        fk_fk: fk.fk_fk_equality_operators,
                    },
                )
            } else {
                incomplete_fk_operator_evidence = true;
                None
            };
            graph.add_edge(DependencyEdge::new(
                fk.from_table,
                fk.to_table,
                DependencyKind::ForeignKey {
                    constraint_name: Some(fk.constraint_name),
                    from_columns: fk.from_columns,
                    to_columns: fk.to_columns,
                    operator_evidence,
                    from_generation: 0,
                },
            ));
        }

        for idx in cache.indexes {
            // Index identities are tracked separately from relation identities.
            baseline_indexes.insert(idx.index_id.clone());
            graph.add_edge(DependencyEdge::new(
                idx.index_id,
                idx.table_id,
                DependencyKind::IndexOnRelation {
                    definition: idx.definition,
                    dependency_columns: idx.dependency_columns,
                    dependency_columns_known: idx.dependency_columns_known,
                    is_concurrent: false,
                    is_immediate: idx.is_immediate,
                    eligibility_known: true,
                },
            ));
        }

        for dependency in cache.dependencies {
            let dependent = dependency.dependent;
            let referenced = dependency.referenced;
            // Older caches created on PostgreSQL 14/15 can contain an
            // internal pg_rewrite self-edge for a view. Ignore it while
            // loading so upgrading safe-migrate does not require a re-sync to
            // restore a meaningful dependency graph.
            if dependent == referenced {
                continue;
            }
            let is_view = relations.get(&dependent).is_some_and(|relation| {
                matches!(
                    relation,
                    RelationOverlay::Present(state)
                        if matches!(
                            state.kind,
                            crate::_internal::model::relation::RelationKind::View
                                | crate::_internal::model::relation::RelationKind::MaterializedView
                    )
                )
            });
            let dependent_schema_is_omitted = baseline_schemas
                .as_ref()
                .is_some_and(|schemas| !schemas.contains(&dependent.schema));
            if is_view || dependent_schema_is_omitted {
                // Scoped caches may intentionally omit the referenced schema.
                // The dependency query can also return a view outside the
                // selected scope when it depends on an in-scope relation.
                // Preserve either direction so a later migration cannot
                // mistake an omitted dependent or referenced object for a
                // safe drop target.
                graph.add_edge(DependencyEdge::new(
                    dependent,
                    referenced,
                    DependencyKind::ViewDependency {
                        view_generation: 0,
                        referenced_column: dependency.referenced_column,
                    },
                ));
            }
        }

        for dependency in cache.view_object_dependencies {
            let dependent = dependency.dependent;
            let dependent_schema_is_omitted = baseline_schemas
                .as_ref()
                .is_some_and(|schemas| !schemas.contains(&dependent.schema));
            let is_view = relations.get(&dependent).is_some_and(|relation| {
                matches!(
                    relation,
                    RelationOverlay::Present(state)
                        if matches!(
                            state.kind,
                            crate::_internal::model::relation::RelationKind::View
                                | crate::_internal::model::relation::RelationKind::MaterializedView
                    )
                )
            });
            if !(is_view || dependent_schema_is_omitted) {
                continue;
            }
            match dependency.target {
                crate::_internal::db::cache::ViewDependencyTarget::Routine { routine } => {
                    graph.add_edge(DependencyEdge::new(
                        dependent,
                        routine.clone(),
                        DependencyKind::ViewUsesRoutine {
                            unresolved_name: None,
                        },
                    ));
                }
                crate::_internal::db::cache::ViewDependencyTarget::Type { ty } => {
                    graph.add_edge(DependencyEdge::new(
                        dependent,
                        ty.clone(),
                        DependencyKind::ViewUsesType,
                    ));
                }
            }
        }

        for dependency in cache.routine_dependencies {
            let dependent = dependency.dependent;
            match dependency.target {
                crate::_internal::db::cache::RoutineDependencyTarget::Relation {
                    relation,
                    column,
                } => {
                    graph.add_edge(DependencyEdge::new(
                        dependent,
                        relation,
                        DependencyKind::RoutineUsesRelation {
                            referenced_column: column,
                        },
                    ));
                }
                crate::_internal::db::cache::RoutineDependencyTarget::Routine { routine } => {
                    graph.add_edge(DependencyEdge::new(
                        dependent,
                        routine,
                        DependencyKind::RoutineUsesRoutine {
                            unresolved_name: None,
                        },
                    ));
                }
                crate::_internal::db::cache::RoutineDependencyTarget::Type { ty } => {
                    graph.add_edge(DependencyEdge::new(
                        dependent,
                        ty,
                        DependencyKind::RoutineUsesType,
                    ));
                }
            }
        }

        for inheritance in cache.inheritances {
            // A committed first phase of DETACH CONCURRENTLY remains visible
            // as an inheritance row with inhdetachpending until FINALIZE.
            // Keep cross-scope endpoints too: they are evidence that an
            // in-scope destructive change may have an omitted dependent.
            graph.add_edge(DependencyEdge::new(
                inheritance.child,
                inheritance.parent,
                if inheritance.detach_pending {
                    DependencyKind::PartitionDetachPending
                } else if inheritance.is_partition {
                    DependencyKind::PartitionOf
                } else {
                    DependencyKind::InheritanceOf
                },
            ));
        }

        for attachment in cache.index_attachments {
            graph.add_edge(DependencyEdge::new(
                attachment.child.clone(),
                attachment.parent.clone(),
                DependencyKind::IndexPartitionOf,
            ));
        }

        for constraint in cache.constraints {
            constraints.insert(
                (constraint.table_id.clone(), constraint.name.clone()),
                constraint,
            );
        }
        for key in cache.constraint_keys {
            graph.add_edge(DependencyEdge::new(
                key.table_id.clone(),
                key.table_id,
                DependencyKind::ConstraintOnRelation {
                    constraint_name: key.constraint_name,
                    columns: key.columns,
                    is_primary: key.is_primary,
                },
            ));
        }
        for dependency in cache.constraint_dependencies {
            graph.add_edge(DependencyEdge::new(
                dependency.table_id.clone(),
                dependency.table_id,
                DependencyKind::ConstraintDependency {
                    constraint_name: dependency.constraint_name,
                    columns: dependency.columns,
                },
            ));
        }

        for dependency in cache.generated_column_dependencies {
            graph.add_edge(DependencyEdge::new(
                dependency.table_id.clone(),
                dependency.table_id,
                DependencyKind::ColumnGeneratedFrom {
                    column: dependency.column_name,
                    depends_on_column: dependency.depends_on_column,
                },
            ));
        }

        for dependency in cache.default_sequence_dependencies {
            graph.add_edge(DependencyEdge::new(
                dependency.table_id,
                dependency.sequence_id,
                DependencyKind::ColumnDefaultOnSequence {
                    column: dependency.column_name,
                },
            ));
        }

        for t in cache.triggers {
            let trigger_key = Self::trigger_key(&t.table_id, &t.trigger_id.name);
            if let Some(RelationOverlay::Present(relation)) = relations.get_mut(&t.table_id) {
                relation.triggers.insert(t.trigger_id.name.clone());
            }
            triggers.insert(
                trigger_key.clone(),
                TriggerOverlay::Present(crate::_internal::model::trigger::TriggerState {
                    name: t.trigger_id.name.clone(),
                    id: trigger_key.clone(),
                    table_id: t.table_id.clone(),
                    function_id: t.function_id.clone(),
                    row_level: t.row_level,
                    timing_event_mask: cache
                        .trigger_timing_events
                        .get(&trigger_key)
                        .copied()
                        .unwrap_or(0),
                    parent_trigger_id: t.parent_trigger_id.clone(),
                    enabled_mode: t.enabled_mode,
                    generation: 0,
                    update_of_columns: t.update_of_columns.clone(),
                    when_columns: t.when_columns.clone(),
                    is_constraint: false,
                }),
            );
            graph.add_edge(DependencyEdge::new(
                trigger_key.clone(),
                t.table_id,
                DependencyKind::TriggerOnTable {
                    trigger_id: trigger_key,
                    function_id: t.function_id,
                    trigger_generation: 0,
                },
            ));
        }

        let mut functions: HashMap<ObjectId, crate::_internal::model::function::FunctionOverlay> =
            HashMap::new();
        for (id, func_state) in &cache.functions {
            functions.insert(
                id.clone(),
                crate::_internal::model::function::FunctionOverlay::Present(func_state.clone()),
            );
        }
        for overlay in functions.values_mut() {
            if let crate::_internal::model::function::FunctionOverlay::Present(function) = overlay {
                function.arg_type_ids = function
                    .arg_types
                    .iter()
                    .map(|raw| {
                        Self::resolve_type_reference_from_catalog(
                            raw,
                            &type_catalog,
                            &catalog_search_path,
                            |id| matches!(relations.get(id), Some(RelationOverlay::Present(_))),
                        )
                    })
                    .collect();
                function.return_type_id = Self::resolve_type_reference_from_catalog(
                    &function.return_type,
                    &type_catalog,
                    &catalog_search_path,
                    |id| matches!(relations.get(id), Some(RelationOverlay::Present(_))),
                );
            }
        }

        let publications = cache
            .publications
            .into_iter()
            .map(|(name, publication)| {
                if let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
                    &publication.scope
                {
                    for object in objects {
                        if let crate::_internal::analysis::facts::PublicationObjectFact::Table {
                            name: relation,
                            ..
                        } = object
                        {
                            let table_id = ObjectId::new(
                                relation
                                    .schema
                                    .as_ref()
                                    .map(|schema| schema.resolve())
                                    .unwrap_or_else(|| "public".to_string()),
                                relation.name.resolve(),
                            );
                            graph.add_edge(DependencyEdge::new(
                                table_id,
                                ObjectId::new("public", &name),
                                DependencyKind::PublicationIncludes {
                                    publication_name: name.clone(),
                                },
                            ));
                        }
                    }
                }
                (
                    name,
                    crate::_internal::model::replication::PublicationOverlay::Present(publication),
                )
            })
            .collect();
        let subscription_baseline_names: HashMap<String, String> = cache
            .subscriptions
            .keys()
            .map(|name| (name.clone(), name.clone()))
            .collect();
        let subscriptions = cache
            .subscriptions
            .into_iter()
            .map(|(name, subscription)| {
                (
                    name,
                    crate::_internal::model::replication::SubscriptionOverlay::Present(
                        subscription,
                    ),
                )
            })
            .collect();

        let created_tablespaces: HashSet<String> = relations
            .values()
            .filter_map(|overlay| match overlay {
                RelationOverlay::Present(rel) => rel.tablespace.clone(),
                RelationOverlay::Dropped => None,
            })
            .collect();

        let access_methods_authoritative = baseline_available && cache.access_methods.is_some();
        let access_methods: HashMap<String, crate::_internal::db::cache::AccessMethodCache> =
            if let Some(synced_ams) = cache.access_methods {
                synced_ams.into_iter().collect()
            } else {
                use crate::_internal::db::cache::{AccessMethodCache, AccessMethodKind};
                [
                    ("heap", AccessMethodKind::Table),
                    ("btree", AccessMethodKind::Index),
                    ("hash", AccessMethodKind::Index),
                    ("gist", AccessMethodKind::Index),
                    ("spgist", AccessMethodKind::Index),
                    ("gin", AccessMethodKind::Index),
                    ("brin", AccessMethodKind::Index),
                ]
                .into_iter()
                .map(|(name, kind)| {
                    (
                        name.to_string(),
                        AccessMethodCache {
                            name: name.to_string(),
                            kind,
                            handler: None,
                        },
                    )
                })
                .collect()
            };

        let tablespaces_authoritative = baseline_available && cache.tablespaces.is_some();
        let mut tablespaces: HashMap<String, crate::_internal::db::cache::TablespaceCache> =
            if let Some(synced_ts) = cache.tablespaces {
                synced_ts.into_iter().collect()
            } else {
                HashMap::new()
            };
        for builtin_ts in ["pg_default", "pg_global"] {
            tablespaces
                .entry(builtin_ts.to_string())
                .or_insert_with(|| crate::_internal::db::cache::TablespaceCache {
                    name: builtin_ts.to_string(),
                    owner: None,
                });
        }
        if let Some(default_ts) = cache.database_default_tablespace.as_ref() {
            tablespaces.entry(default_ts.clone()).or_insert_with(|| {
                crate::_internal::db::cache::TablespaceCache {
                    name: default_ts.clone(),
                    owner: None,
                }
            });
        }
        for ts_name in &created_tablespaces {
            tablespaces.entry(ts_name.clone()).or_insert_with(|| {
                crate::_internal::db::cache::TablespaceCache {
                    name: ts_name.clone(),
                    owner: None,
                }
            });
        }

        let event_triggers_authoritative = baseline_available && cache.event_triggers.is_some();
        let event_triggers: HashMap<String, crate::_internal::db::cache::EventTriggerCache> = cache
            .event_triggers
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let foreign_data_wrappers_authoritative =
            baseline_available && cache.foreign_data_wrappers.is_some();
        let foreign_data_wrappers: HashMap<
            String,
            crate::_internal::db::cache::ForeignDataWrapperCache,
        > = cache
            .foreign_data_wrappers
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let foreign_servers_authoritative = baseline_available && cache.foreign_servers.is_some();
        let foreign_servers: HashMap<String, crate::_internal::db::cache::ForeignServerCache> =
            cache
                .foreign_servers
                .map(|m| m.into_iter().collect())
                .unwrap_or_default();
        let user_mappings_authoritative = baseline_available && cache.user_mappings.is_some();
        let user_mappings = cache.user_mappings.unwrap_or_default();
        let opclasses_authoritative = baseline_available && cache.opclasses.is_some();
        let collations_authoritative = baseline_available && cache.collations.is_some();
        let languages_authoritative = baseline_available && cache.languages.is_some();
        let languages: HashMap<String, crate::_internal::db::cache::LanguageCache> = cache
            .languages
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let transforms_authoritative = baseline_available && cache.transforms.is_some();
        let transforms: HashMap<(ObjectId, String), crate::_internal::db::cache::TransformCache> =
            cache
                .transforms
                .map(|m| m.into_iter().collect())
                .unwrap_or_default();
        let operators_authoritative = baseline_available && cache.operators.is_some();
        let operators: HashMap<
            crate::_internal::db::cache::OperatorKey,
            crate::_internal::db::cache::OperatorCache,
        > = cache
            .operators
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let opfamilies_authoritative = baseline_available && cache.opfamilies.is_some();
        let opfamilies: HashMap<
            (String, String, String),
            crate::_internal::db::cache::OpfamilyCache,
        > = cache
            .opfamilies
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let conversions_authoritative = baseline_available && cache.conversions.is_some();
        let conversions: HashMap<ObjectId, crate::_internal::db::cache::ConversionCache> = cache
            .conversions
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let ts_parsers_authoritative = baseline_available && cache.ts_parsers.is_some();
        let ts_parsers: HashMap<ObjectId, crate::_internal::db::cache::TsParserCache> = cache
            .ts_parsers
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let ts_templates_authoritative = baseline_available && cache.ts_templates.is_some();
        let ts_templates: HashMap<ObjectId, crate::_internal::db::cache::TsTemplateCache> = cache
            .ts_templates
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let ts_dicts_authoritative = baseline_available && cache.ts_dicts.is_some();
        let ts_dicts: HashMap<ObjectId, crate::_internal::db::cache::TsDictCache> = cache
            .ts_dicts
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let ts_configs_authoritative = baseline_available && cache.ts_configs.is_some();
        let ts_configs: HashMap<ObjectId, crate::_internal::db::cache::TsConfigCache> = cache
            .ts_configs
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        let view_operator_deps = cache.view_operator_deps.unwrap_or_default();

        let default_acls = cache.default_acls.unwrap_or_default();
        let schema_privileges: HashMap<String, crate::_internal::model::relation::PrivilegeMatrix> =
            cache.schema_privileges.into_iter().collect();
        let function_privileges: HashMap<
            ObjectId,
            crate::_internal::model::relation::PrivilegeMatrix,
        > = cache.function_privileges.into_iter().collect();
        let type_privileges: HashMap<ObjectId, crate::_internal::model::relation::PrivilegeMatrix> =
            cache.type_privileges.into_iter().collect();
        let sequence_privileges: HashMap<
            ObjectId,
            crate::_internal::model::relation::PrivilegeMatrix,
        > = cache.sequence_privileges.into_iter().collect();

        let mut state = Self {
            pg_version_num: cache.pg_version_num,
            not_evaluated: Vec::new(),
            asserted_pg_version_num: None,
            target_database: None,
            database_default_tablespace: cache.database_default_tablespace,
            baseline_created_at_unix_secs: baseline_available
                .then_some(())
                .and(cache.metadata.created_at_unix_secs)
                .filter(|&ts| ts > 0),
            capability_bits: if baseline_available {
                cache.capability_bits
            } else {
                0
            },
            logical_replication_slots: if baseline_available {
                cache.logical_replication_slots
            } else {
                Vec::new()
            },
            subscription_relations: if baseline_available {
                cache.subscription_relations
            } else {
                std::collections::BTreeMap::new()
            },
            baseline_available,
            baseline_boundary_queries_complete,
            baseline_routine_dependencies_complete,
            baseline_coverage,
            baseline_schemas,
            baseline_relations,
            baseline_indexes,
            baseline_foreign_keys,
            baseline_fk_dependencies,
            baseline_sequences,
            baseline_functions,
            baseline_constraints,
            scoped_external_dependencies,
            external_referencing_schemas,
            co_dropped_objects: HashSet::new(),
            local: LocalState {
                schemas,
                relations,
                types,
                functions,
                sequences,
                extensions,
                publications,
                publication_rel_columns: if baseline_available {
                    cache.publication_rel_columns
                } else {
                    std::collections::BTreeMap::new()
                },
                subscriptions,
                roles: cache
                    .roles
                    .into_iter()
                    .map(|(id, role)| {
                        (
                            id,
                            crate::_internal::model::role::RoleOverlay::Present(role),
                        )
                    })
                    .collect(),
                role_membership_grantors: cache.role_membership_grantors,
                role_membership_grantors_complete: cache.role_membership_grantors_complete,
                bootstrap_superuser: cache.bootstrap_superuser,
                triggers,
                constraints,
                graph,
                search_path: Vec::new(),
                builtin_types: cache
                    .builtin_types
                    .map(std::sync::Arc::new)
                    .unwrap_or_else(BuiltinTypeCatalogue::fallback_arc),
                opclasses: cache.opclasses.unwrap_or_default(),
                collations: cache.collations.unwrap_or_default(),
                casts: cache
                    .casts
                    .unwrap_or_else(|| CastCatalogue::fallback_for_version(cache.pg_version_num)),
                aggregates: cache.aggregates.unwrap_or_else(|| {
                    AggregateCatalogue::fallback_for_version(cache.pg_version_num)
                }),
                temp_namespace_created: false,
                search_path_template: default_search_path_template.clone(),
                session_search_path_template: default_search_path_template.clone(),
                default_search_path_template,
                source_existing_schemas,
                lock_timeout: ScopedSetting::new(source_lock_timeout),
                statement_timeout: ScopedSetting::new(source_statement_timeout),
                idle_in_transaction_session_timeout: ScopedSetting::new(None),
                transaction_timeout: ScopedSetting::new(None),
                check_function_bodies: ScopedSetting::new(true),
                timezone_is_utc: ScopedSetting::new(
                    if baseline_available
                        && (cache.capability_bits
                            & crate::_internal::db::cache::CAPABILITY_SERVER_TIMEZONE)
                            != 0
                    {
                        cache.server_timezone_is_utc.unwrap_or(false)
                    } else {
                        false
                    },
                ),
                created_tablespaces,
                access_methods,
                access_methods_authoritative,
                tablespaces,
                tablespaces_authoritative,
                event_triggers,
                event_triggers_authoritative,
                foreign_data_wrappers,
                foreign_data_wrappers_authoritative,
                foreign_servers,
                foreign_servers_authoritative,
                user_mappings,
                user_mappings_authoritative,
                opclasses_authoritative,
                collations_authoritative,
                languages,
                languages_authoritative,
                transforms,
                transforms_authoritative,
                operators,
                operators_authoritative,
                opfamilies,
                opfamilies_authoritative,
                conversions,
                conversions_authoritative,
                ts_parsers,
                ts_parsers_authoritative,
                ts_templates,
                ts_templates_authoritative,
                ts_dicts,
                ts_dicts_authoritative,
                ts_configs,
                ts_configs_authoritative,
                view_operator_deps,
                default_acls,
                schema_privileges,
                function_privileges,
                type_privileges,
                sequence_privileges,
                prepared_statements: HashSet::new(),
                tx_added_enum_values: HashMap::new(),
                committed_rls_checks: Vec::new(),
                committed_rls_permissive_tables: HashSet::new(),
                current_role,
                current_role_known,
                persistent_current_role,
                persistent_current_role_known,
                session_role,
                session_role_known,
                persistent_session_role,
                persistent_session_role_known,
                authenticated_role,
                authenticated_role_known,
                roles_known,
                confidence: Confidence::Exact,
                evidence: EvidenceLog::default(),
                current_evidence_location: None,
                prepare_validation_only: false,
                transactions: Vec::new(),
                statement_undo_log: None,
                statement_snapshot_ids: HashSet::new(),
                transaction_aborted: false,
                tx_read_only: false,
                subscription_baseline_names,
                statement_dml_targets: Vec::new(),
                script_locked_tables: Vec::new(),
                script_dml_targets: Vec::new(),
                compound_alter_access_exclusive_targets: HashSet::new(),
                compound_alter_mixed_lock_targets: HashSet::new(),
                table_rewrite_statements: HashMap::new(),
                current_statement_seq: 0,
                generation_counter: 0,
            },
        };
        state.refresh_role_sensitive_search_path();
        if baseline_available && incomplete_fk_operator_evidence {
            state.taint(
                crate::_internal::analysis::evidence::EvidenceCode::CatalogCoverageIncomplete,
                crate::_internal::analysis::evidence::EvidenceScope::Chain,
            );
        }
        state.hydrate_range_type_references(&catalog_search_path);
        state.hydrate_statistics_expression_dependencies(&baseline_statistics_routines);
        state.hydrate_column_default_routine_dependencies();
        state.hydrate_cast_dependencies();
        state
    }

    /// Populates `pg_depend`-equivalent cast dependencies from hydrated custom casts (`CREATE CAST`).
    fn hydrate_cast_dependencies(&mut self) {
        self.local.casts.clear_cast_dependencies();
        if !self.local.casts.has_full_cast_coverage() {
            return;
        }
        let entries = self.local.casts.entries();
        for entry in entries {
            let mut required_casts = Vec::new();
            match &entry.method {
                crate::_internal::model::cast::CastEntryMethod::WithoutFunction => {}
                crate::_internal::model::cast::CastEntryMethod::WithInout => {
                    let src_base = self.unwrap_domain_to_base(entry.source.clone());
                    let dst_base = self.unwrap_domain_to_base(entry.target.clone());
                    if matches!(src_base.as_str(), "text" | "character varying")
                        && let Some(in_dep) =
                            self.resolve_binary_coercible_cast_dependency(&entry.source, "text")
                    {
                        required_casts.push(in_dep);
                    }
                    if matches!(dst_base.as_str(), "text" | "character varying")
                        && let Some(out_dep) =
                            self.resolve_binary_coercible_cast_dependency("text", &entry.target)
                        && !required_casts.contains(&out_dep)
                    {
                        required_casts.push(out_dep);
                    }
                }
                crate::_internal::model::cast::CastEntryMethod::WithFunction(Some(func_id)) => {
                    if let Some(crate::_internal::model::function::FunctionOverlay::Present(
                        fn_state,
                    )) = self.local.functions.get(func_id)
                        && let Some(first_arg) = fn_state.arg_types.first()
                    {
                        if let Some(in_dep) =
                            self.resolve_binary_coercible_cast_dependency(&entry.source, first_arg)
                        {
                            required_casts.push(in_dep);
                        }
                        if let Some(out_dep) = self.resolve_binary_coercible_cast_dependency(
                            &fn_state.return_type,
                            &entry.target,
                        ) && !required_casts.contains(&out_dep)
                        {
                            required_casts.push(out_dep);
                        }
                    } else if let Some((_, raw_args)) = func_id.name.split_once('(')
                        && let Some(inner) = raw_args.strip_suffix(')')
                        && let Some(first_arg) = super::apply_relation::split_top_level(inner, ',')
                            .into_iter()
                            .next()
                            .map(str::trim)
                        && !first_arg.is_empty()
                        && let Some(in_dep) =
                            self.resolve_binary_coercible_cast_dependency(&entry.source, first_arg)
                    {
                        required_casts.push(in_dep);
                    }
                }
                crate::_internal::model::cast::CastEntryMethod::WithFunction(None) => {}
            }
            if !required_casts.is_empty() {
                self.local.casts.set_cast_dependencies(
                    &entry.source,
                    &entry.target,
                    required_casts,
                );
            }
        }
    }

    /// Records `ColumnDefaultOnSequence` edges for `nextval(...)` calls inside a column's `DEFAULT` expression.
    pub(super) fn record_column_default_sequence_deps(
        &mut self,
        table_id: &ObjectId,
        column: &str,
        default_expr: &crate::_internal::analysis::expr_ir::ExprIr,
    ) {
        if !Self::expression_contains_nextval(default_expr) {
            return;
        }
        let matching_sequences = self
            .local
            .sequences
            .iter()
            .filter_map(|(id, overlay)| {
                matches!(
                    overlay,
                    crate::_internal::model::sequence::SequenceOverlay::Present(_)
                )
                .then_some(id.clone())
            })
            .filter(|id| Self::expression_references_sequence(default_expr, id))
            .collect::<Vec<_>>();
        match matching_sequences.as_slice() {
            [sequence] => self.local.graph.add_edge(DependencyEdge::new(
                table_id.clone(),
                sequence.clone(),
                DependencyKind::ColumnDefaultOnSequence {
                    column: column.to_string(),
                },
            )),
            _ => self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            ),
        }
    }

    /// Records `ColumnDefaultOnRoutine` edges for routine calls inside a column's `DEFAULT` expression.
    pub(super) fn record_column_default_routine_deps(
        &mut self,
        table_id: &ObjectId,
        column: &str,
        raw_routines: &[crate::_internal::analysis::facts::RoutineReferenceFact],
    ) {
        if raw_routines.is_empty() {
            return;
        }
        for routine in crate::_internal::analysis::resolver::Resolver::resolve_view_routines(
            raw_routines,
            Some(table_id),
            self,
        ) {
            let (referenced, unresolved_name) = match routine.signature {
                Some(sig) => (sig, None),
                None => (routine.name.clone(), Some(routine.name.clone())),
            };
            if routine.name.schema == "pg_catalog"
                && !self.local.functions.contains_key(&referenced)
            {
                continue;
            }
            self.local.graph.add_edge(DependencyEdge::new(
                table_id.clone(),
                referenced,
                DependencyKind::ColumnDefaultOnRoutine {
                    column: column.to_string(),
                    unresolved_name,
                },
            ));
        }
    }

    /// Populates `ColumnDefaultOnRoutine` edges from hydrated column `DEFAULT` expressions.
    fn hydrate_column_default_routine_dependencies(&mut self) {
        let mut default_exprs = Vec::new();
        for (table_id, overlay) in &self.local.relations {
            let RelationOverlay::Present(rel) = overlay else {
                continue;
            };
            for col in &rel.columns {
                if let Some(ref expr_sql) = col.default_expr_text
                    && !expr_sql.trim().is_empty()
                {
                    default_exprs.push((table_id.clone(), col.name.clone(), expr_sql.clone()));
                }
            }
        }
        for (table_id, col_name, expr_sql) in default_exprs {
            // `extract_view_routines` only inspects `ast::CallExpr`, which always
            // requires `(` for its argument list; skip parsing plain literals/casts.
            if !expr_sql.contains('(') {
                continue;
            }
            let synthetic = format!("SELECT {expr_sql};");
            let parsed = squawk_syntax::SourceFile::parse(&synthetic);
            use squawk_syntax::ast::AstNode;
            let raw_routines = crate::_internal::ast::visitor::AstVisitor::extract_view_routines(
                parsed.tree().syntax(),
            );
            self.record_column_default_routine_deps(&table_id, &col_name, &raw_routines);
        }
    }

    /// Populates `StatisticsUsesRoutine` and `StatisticsUsesType` edges from hydrated extended statistics expressions.
    fn hydrate_statistics_expression_dependencies(
        &mut self,
        statistics_routines: &std::collections::BTreeMap<ObjectId, Vec<ObjectId>>,
    ) {
        let mut stats_exprs = Vec::new();
        for (table_id, overlay) in &self.local.relations {
            let RelationOverlay::Present(rel) = overlay else {
                continue;
            };
            for (stats_id, stats) in &rel.extended_statistics {
                if let Some(ref exprs_sql) = stats.expressions
                    && !exprs_sql.trim().is_empty()
                {
                    stats_exprs.push((table_id.clone(), stats_id.clone(), exprs_sql.clone()));
                }
            }
        }
        for (table_id, stats_id, exprs_sql) in stats_exprs {
            let exact_routines = statistics_routines.get(&stats_id);
            let may_have_cast = exprs_sql.contains("::")
                || exprs_sql.contains('\'')
                || exprs_sql
                    .as_bytes()
                    .windows(4)
                    .any(|w| w.eq_ignore_ascii_case(b"cast"));
            let need_routine_parse = exact_routines.is_none() && exprs_sql.contains('(');

            let (raw_routines, raw_types) = if need_routine_parse || may_have_cast {
                let synthetic = format!("SELECT {exprs_sql};");
                let parsed = squawk_syntax::SourceFile::parse(&synthetic);
                use squawk_syntax::ast::AstNode;
                let tree = parsed.tree();
                let syntax = tree.syntax();
                let routines = if need_routine_parse {
                    crate::_internal::ast::visitor::AstVisitor::extract_view_routines(syntax)
                } else {
                    Vec::new()
                };
                let types = if may_have_cast {
                    crate::_internal::ast::visitor::AstVisitor::extract_view_cast_types(syntax)
                } else {
                    Vec::new()
                };
                (routines, types)
            } else {
                (Vec::new(), Vec::new())
            };

            if let Some(exact_routines) = exact_routines {
                for sig in exact_routines {
                    self.local.graph.add_edge(DependencyEdge::new(
                        stats_id.clone(),
                        sig.clone(),
                        DependencyKind::StatisticsUsesRoutine {
                            table_id: table_id.clone(),
                            unresolved_name: None,
                        },
                    ));
                }
            } else if !raw_routines.is_empty() {
                for routine in crate::_internal::analysis::resolver::Resolver::resolve_view_routines(
                    &raw_routines,
                    Some(&table_id),
                    self,
                ) {
                    let (referenced, unresolved_name) = match routine.signature {
                        Some(sig) => (sig, None),
                        None => (routine.name.clone(), Some(routine.name)),
                    };
                    self.local.graph.add_edge(DependencyEdge::new(
                        stats_id.clone(),
                        referenced,
                        DependencyKind::StatisticsUsesRoutine {
                            table_id: table_id.clone(),
                            unresolved_name,
                        },
                    ));
                }
            }
            if !raw_types.is_empty() {
                for ty in crate::_internal::analysis::resolver::Resolver::resolve_cast_types(
                    &raw_types, self,
                ) {
                    self.local.graph.add_edge(DependencyEdge::new(
                        stats_id.clone(),
                        ty,
                        DependencyKind::StatisticsUsesType {
                            table_id: table_id.clone(),
                        },
                    ));
                }
            }
        }
    }

    /// Fill missing range IDs by resolving the names stored in the cache.
    fn hydrate_range_type_references(&mut self, _catalog_search_path: &[SearchPathEntry]) {
        let range_keys: Vec<ObjectId> = self
            .local
            .types
            .iter()
            .filter_map(|(id, overlay)| {
                if let TypeOverlay::Present(TypeState {
                    kind: TypeKind::Range { .. },
                    ..
                }) = overlay
                {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();

        for range_id in range_keys {
            let (opclass_str, canonical_str, diff_str, subtype_str) = {
                let Some(TypeOverlay::Present(TypeState {
                    kind:
                        TypeKind::Range {
                            opclass,
                            canonical,
                            subtype_diff,
                            subtype,
                            ..
                        },
                    ..
                })) = self.local.types.get(&range_id)
                else {
                    continue;
                };
                (
                    opclass.clone(),
                    canonical.clone(),
                    subtype_diff.clone(),
                    subtype.clone(),
                )
            };

            let opclass_id = opclass_str.as_deref().and_then(|written| {
                let w = if let Some((s, n)) = written.split_once('.') {
                    crate::_internal::model::index::WrittenName {
                        schema: Some(s.to_string()),
                        name: n.to_string(),
                    }
                } else {
                    crate::_internal::model::index::WrittenName {
                        schema: None,
                        name: written.to_string(),
                    }
                };
                self.local
                    .opclasses
                    .resolve(&w, "btree", self.search_path())
                    .map(|o| ObjectId::new(o.family.schema.clone(), o.name.clone()))
            });

            let canonical_id = canonical_str.as_deref().and_then(|canon_name| {
                self.resolve_internal_routine_id(canon_name, &range_id.name)
            });

            let subtype_diff_id = diff_str.as_deref().and_then(|diff_name| {
                // A subtype-diff routine is keyed by two subtype arguments.
                let subtype_name = subtype_str.as_deref().unwrap_or("anyelement");
                let signature = format!("{subtype_name},{subtype_name}");
                self.resolve_internal_routine_id(diff_name, &signature)
            });

            if let Some(TypeOverlay::Present(TypeState {
                kind:
                    TypeKind::Range {
                        opclass_id: target_opclass_id,
                        canonical_id: target_canon_id,
                        subtype_diff_id: target_diff_id,
                        ..
                    },
                ..
            })) = self.local.types.get_mut(&range_id)
            {
                if target_opclass_id.is_none() {
                    *target_opclass_id = opclass_id;
                }
                if target_canon_id.is_none() {
                    *target_canon_id = canonical_id;
                }
                if target_diff_id.is_none() {
                    *target_diff_id = subtype_diff_id;
                }
            }
        }
    }

    /// Construct state from a cache after validating its cross-record
    /// invariants, preserving the requested baseline-availability flag.
    ///
    /// An unavailable baseline is a synthetic empty cache with no coverage, so
    /// validating it would reject the very state `--no-cache` asks for.
    /// Construct state from a [`crate::_internal::db::cache::ValidatedDbCache`]
    /// without re-running semantic validation.
    pub(crate) fn with_validated_baseline(
        validated: crate::_internal::db::cache::ValidatedDbCache,
    ) -> Self {
        Self::with_baseline(validated.into_inner(), true)
    }
}
