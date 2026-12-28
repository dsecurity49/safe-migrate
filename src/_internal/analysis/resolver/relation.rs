//! Resolution for table, index, access-method, tablespace, `REINDEX`, and `CLUSTER` DDL.
//!
//! Resolves `CREATE/ALTER/DROP TABLE`, `CREATE/ALTER/DROP INDEX`, `REINDEX`, `CLUSTER`,
//! access methods, and tablespaces, expanding multi-action `ALTER TABLE` statements into
//! ordered [`Mutation`] sequences.

use super::Resolver;
use crate::_internal::analysis::expr_ir::ExprIr;
use crate::_internal::analysis::facts::{
    AlterIndexActionFact, ReindexTargetKindFact, StatisticsTarget,
};
use crate::_internal::analysis::facts::{
    AlterTableActionFact, ColumnFact, FkFact, PersistenceFact, SelectOutputFact,
    TableConstraintFact,
};
use crate::_internal::analysis::mutations::{
    AlterIndexActionMutation, AlterIndexMutation, CreateIndex, ReindexTargetMutation,
};
use crate::_internal::analysis::mutations::{
    AlterTable, AlterTableActionMutation, ColumnMutation, CreateTable, DropIndex,
    DropMaterializedViewMutation, DropTable, DropViewMutation, FkMutation,
    IdentitySequenceOptionsMutation, LikeSourceMutation, Mutation, PersistenceMutation, Rename,
};
use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::ast::identifiers::{ObjectId, QualifiedName};
use crate::_internal::model::index::{IndexOrder, IndexPredicate, WrittenName};
use crate::_internal::report::violations::ObjectKind;
impl Resolver {
    /// Resolve CREATE TABLE inputs and sources into a mutation.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_table(
        name: &QualifiedName,
        if_not_exists: bool,
        as_select: bool,
        with_no_data: bool,
        persistence: &PersistenceFact,
        on_commit: Option<crate::_internal::analysis::facts::OnCommitFact>,
        columns: &[ColumnFact],
        foreign_keys: &[FkFact],
        table_constraints: &[TableConstraintFact],
        partition_by: &Option<String>,
        partition_keys: &[(String, String)],
        partition_strategy: &Option<String>,
        partition_of: &Option<QualifiedName>,
        partition_bound: &Option<String>,
        inherits: &[QualifiedName],
        like_sources: &[crate::_internal::analysis::facts::LikeSourceFact],
        of_type: &Option<QualifiedName>,
        select_source: &Option<QualifiedName>,
        select_outputs: &[SelectOutputFact],
        select_projection_complete: bool,
        access_method: &Option<String>,
        tablespace: &Option<String>,
        options: &[crate::_internal::analysis::facts::AttributeFact],
        state: &AnalysisState,
    ) -> Mutation {
        let persistence = match persistence {
            PersistenceFact::Permanent => PersistenceMutation::Permanent,
            PersistenceFact::Temporary => PersistenceMutation::Temporary,
            PersistenceFact::Unlogged => PersistenceMutation::Unlogged,
        };
        let on_commit = on_commit.map(|action| match action {
            crate::_internal::analysis::facts::OnCommitFact::PreserveRows => {
                crate::_internal::analysis::mutations::OnCommitMutation::PreserveRows
            }
            crate::_internal::analysis::facts::OnCommitFact::DeleteRows => {
                crate::_internal::analysis::mutations::OnCommitMutation::DeleteRows
            }
            crate::_internal::analysis::facts::OnCommitFact::Drop => {
                crate::_internal::analysis::mutations::OnCommitMutation::Drop
            }
        });
        let mut columns: Vec<ColumnMutation> = columns
            .iter()
            .map(|column| ColumnMutation {
                name: column.name.clone(),
                ty: column.ty.clone(),
                type_modifier: None,
                not_null: column.not_null,
                is_primary_key: column.is_primary_key,
                primary_key_constraint_name: column.primary_key_constraint_name.clone(),
                primary_key_is_deferrable: column.primary_key_is_deferrable,
                is_unique: column.is_unique,
                unique_constraint_name: column.unique_constraint_name.clone(),
                unique_is_deferrable: column.unique_is_deferrable,
                default: column.default.clone(),
                generation: column.generation,
                identity_sequence: column.identity_sequence.as_ref().map(|options| {
                    crate::_internal::analysis::mutations::IdentitySequenceOptionsMutation {
                        data_type: options.data_type.clone(),
                        start_value: options.start_value,
                        increment: options.increment,
                        min_value: options.min_value,
                        max_value: options.max_value,
                        cache_size: options.cache_size,
                        cycle: options.cycle,
                        persistence: options.persistence,
                        sequence_name: options.sequence_name.as_ref().map(|seq_name| {
                            if persistence == PersistenceMutation::Temporary
                                && seq_name.schema.is_none()
                            {
                                ObjectId::new("pg_temp", seq_name.name.resolve())
                            } else {
                                Self::resolve_creation_name(seq_name, state)
                            }
                        }),
                        duplicate_option: options.duplicate_option.clone(),
                    }
                }),
                generated_expr: column.generated_expr.clone(),
                generated_expr_sql: column.generated_expr_sql.clone(),
                collation: column.collation.clone(),
                conflicting_nullability: column.conflicting_nullability,
                unique_nulls_not_distinct: column.unique_nulls_not_distinct,
            })
            .collect();
        let of_type = of_type
            .as_ref()
            .map(|name| Self::resolve_type_lookup_name(name, state));
        let mut as_select_columns_known = !as_select;
        if as_select && select_projection_complete {
            let source_id = select_source
                .as_ref()
                .map(|source| Self::resolve_relation_lookup_name(source, state));
            if let Some(source_id) = source_id
                && let Some(crate::_internal::model::relation::RelationOverlay::Present(source)) =
                    state.local.relations.get(&source_id)
            {
                let mut projected = Vec::new();
                let mut complete = true;
                for output in select_outputs {
                    match output {
                        SelectOutputFact::AllColumns => {
                            if !source.columns_complete {
                                complete = false;
                                break;
                            }
                            projected.extend(source.columns.iter().map(|column| ColumnMutation {
                                name: column.name.clone(),
                                ty: column.data_type.clone(),
                                type_modifier: column.type_modifier,
                                not_null: false,
                                is_primary_key: false,
                                primary_key_constraint_name: None,
                                primary_key_is_deferrable: false,
                                is_unique: false,
                                unique_constraint_name: None,
                                unique_is_deferrable: false,
                                default: None,
                                generation:
                                    crate::_internal::analysis::facts::ColumnGeneration::Ordinary,
                                identity_sequence: None,
                                generated_expr: None,
                                generated_expr_sql: None,
                                collation: None,
                                conflicting_nullability: false,
                                unique_nulls_not_distinct: false,
                            }));
                        }
                        SelectOutputFact::Column {
                            source_name,
                            output_name,
                        } => {
                            let Some(column) = source.get_column(source_name) else {
                                complete = false;
                                break;
                            };
                            projected.push(ColumnMutation {
                                name: output_name.clone(),
                                ty: column.data_type.clone(),
                                type_modifier: column.type_modifier,
                                not_null: false,
                                is_primary_key: false,
                                primary_key_constraint_name: None,
                                primary_key_is_deferrable: false,
                                is_unique: false,
                                unique_constraint_name: None,
                                unique_is_deferrable: false,
                                default: None,
                                generation:
                                    crate::_internal::analysis::facts::ColumnGeneration::Ordinary,
                                identity_sequence: None,
                                generated_expr: None,
                                generated_expr_sql: None,
                                collation: None,
                                conflicting_nullability: false,
                                unique_nulls_not_distinct: false,
                            });
                        }
                        SelectOutputFact::Typed {
                            output_name,
                            declared_type,
                        } => {
                            projected.push(ColumnMutation {
                                name: output_name.clone(),
                                ty: declared_type.clone(),
                                type_modifier: None,
                                not_null: false,
                                is_primary_key: false,
                                primary_key_constraint_name: None,
                                primary_key_is_deferrable: false,
                                is_unique: false,
                                unique_constraint_name: None,
                                unique_is_deferrable: false,
                                default: None,
                                generation:
                                    crate::_internal::analysis::facts::ColumnGeneration::Ordinary,
                                identity_sequence: None,
                                generated_expr: None,
                                generated_expr_sql: None,
                                collation: None,
                                conflicting_nullability: false,
                                unique_nulls_not_distinct: false,
                            });
                        }
                    }
                }
                if complete {
                    columns = projected;
                    as_select_columns_known = true;
                }
            }
        }
        let foreign_keys = foreign_keys
            .iter()
            .map(|foreign_key| FkMutation {
                constraint_name: foreign_key.constraint_name.clone(),
                to_table: Self::resolve_relation_lookup_name(&foreign_key.references, state),
                from_columns: foreign_key.from_columns.clone(),
                to_columns: foreign_key.to_columns.clone(),
                on_delete_cascade: foreign_key.on_delete_cascade,
                on_update_cascade: foreign_key.on_update_cascade,
                has_explicit_on_delete: foreign_key.has_explicit_on_delete,
                on_delete_restrict: foreign_key.on_delete_restrict,
                on_update_restrict: foreign_key.on_update_restrict,
                is_deferrable: foreign_key.is_deferrable,
                unsupported_period_action: foreign_key.unsupported_period_action.clone(),
                not_enforced: foreign_key.not_enforced,
                has_enforced_clause: foreign_key.has_enforced_clause,
            })
            .collect();
        let is_temporary = matches!(persistence, PersistenceMutation::Temporary);
        let id = if is_temporary {
            Self::resolve_temp_creation_name(name, state)
        } else {
            Self::resolve_creation_name(name, state)
        };
        Mutation::CreateTable(CreateTable {
            id,
            if_not_exists,
            as_select,
            with_no_data,
            as_select_columns_known,
            persistence,
            on_commit,
            columns,
            foreign_keys,
            table_constraints: table_constraints.to_vec(),
            partition_by: partition_by.clone(),
            partition_keys: partition_keys.to_vec(),
            partition_strategy: partition_strategy.clone(),
            partition_of: partition_of
                .as_ref()
                .map(|parent| Self::resolve_relation_lookup_name(parent, state)),
            partition_bound: partition_bound.clone(),
            inherits: inherits
                .iter()
                .map(|parent| Self::resolve_relation_lookup_name(parent, state))
                .collect(),
            like_sources: like_sources
                .iter()
                .map(|source| LikeSourceMutation {
                    relation: Self::resolve_relation_lookup_name(&source.relation, state),
                    properties: source.properties,
                })
                .collect(),
            of_type,
            access_method: access_method.clone(),
            tablespace: tablespace.clone(),
            options: options.to_vec(),
        })
    }

    /// Resolve ALTER TABLE actions in order; missing targets and RENAMEs are separate.
    pub(super) fn resolve_alter_table(
        table_name: &QualifiedName,
        only: bool,
        if_exists: bool,
        actions: &[AlterTableActionFact],
        state: &AnalysisState,
    ) -> Vec<Mutation> {
        let id = Self::resolve_relation_lookup_name(table_name, state);
        let mut mutations = Vec::with_capacity(actions.len());
        if !if_exists {
            mutations.extend(Self::unresolved_reference(ObjectKind::Table, &id, state));
        }
        let mut tracked_columns: std::collections::HashSet<String> =
            match state.local.relations.get(&id) {
                Some(crate::_internal::model::relation::RelationOverlay::Present(rel))
                    if !state.baseline_relation_is_known(&id) || !rel.columns.is_empty() =>
                {
                    rel.columns.iter().map(|c| c.name.clone()).collect()
                }
                _ => std::collections::HashSet::new(),
            };
        let mut deferred_inline_non_fks: Vec<AlterTableActionFact> = Vec::new();
        let mut deferred_inline_fks: Vec<AlterTableActionFact> = Vec::new();
        for action_fact in actions {
            let action = match action_fact {
                AlterTableActionFact::AddColumn {
                    name,
                    ty,
                    if_not_exists,
                    not_null,
                    default,
                    generation,
                    identity_sequence,
                    generated_expr,
                    generated_expr_sql,
                    inline_constraints,
                } => {
                    let already_exists = tracked_columns.contains(name);
                    tracked_columns.insert(name.clone());
                    mutations.push(Mutation::AlterTable(AlterTable {
                        id: id.clone(),
                        only,
                        if_exists,
                        action: AlterTableActionMutation::AddColumn {
                            name: name.clone(),
                            ty: ty.clone(),
                            if_not_exists: *if_not_exists,
                            not_null: *not_null,
                            default: default.clone(),
                            depends_on: None,
                            generation: *generation,
                            identity_sequence: identity_sequence.as_ref().map(|options| {
                                Self::resolve_identity_sequence_options(
                                    options,
                                    id.schema == "pg_temp",
                                    state,
                                )
                            }),
                            generated_expr: generated_expr.clone(),
                            generated_expr_sql: generated_expr_sql.clone(),
                        },
                    }));
                    if !(*if_not_exists && already_exists) && !inline_constraints.is_empty() {
                        for ic in inline_constraints {
                            if matches!(ic, AlterTableActionFact::AddForeignKey { .. }) {
                                deferred_inline_fks.push(ic.clone());
                            } else {
                                deferred_inline_non_fks.push(ic.clone());
                            }
                        }
                    }
                    continue;
                }
                AlterTableActionFact::DropColumn {
                    name,
                    if_exists,
                    cascade,
                } => {
                    tracked_columns.remove(name);
                    AlterTableActionMutation::DropColumn {
                        name: name.clone(),
                        if_exists: *if_exists,
                        cascade: *cascade,
                    }
                }
                AlterTableActionFact::RenameColumn { from, to } => {
                    let from_name = from.resolve();
                    let to_name = to.resolve();
                    if tracked_columns.remove(&from_name) {
                        tracked_columns.insert(to_name.clone());
                    }
                    AlterTableActionMutation::RenameColumn {
                        from: from_name,
                        to: to_name,
                    }
                }
                AlterTableActionFact::RenameTo { new_name } => {
                    let mut new_id = ObjectId::new(id.schema.clone(), new_name.resolve());
                    new_id.inferred_schema = id.inferred_schema;
                    mutations.push(Mutation::Rename(Rename {
                        old_id: id.clone(),
                        new_id,
                        if_exists,
                    }));
                    continue;
                }
                AlterTableActionFact::SetSchema { new_schema } => {
                    mutations.push(Mutation::Rename(Rename {
                        old_id: id.clone(),
                        new_id: ObjectId::new(new_schema, &id.name),
                        if_exists,
                    }));
                    continue;
                }
                AlterTableActionFact::AddForeignKey {
                    constraint_name,
                    references,
                    from_columns,
                    to_columns,
                    not_valid,
                    not_enforced,
                    has_enforced_clause,
                    on_delete_cascade,
                    on_update_cascade,
                    has_explicit_on_delete,
                    on_delete_restrict,
                    on_update_restrict,
                    is_deferrable,
                    unsupported_period_action,
                } => {
                    let to_table = Self::resolve_relation_lookup_name(references, state);
                    AlterTableActionMutation::AddForeignKey {
                        constraint_name: constraint_name.clone(),
                        to_table,
                        from_columns: from_columns.clone(),
                        to_columns: to_columns.clone(),
                        not_valid: *not_valid,
                        not_enforced: *not_enforced,
                        has_enforced_clause: *has_enforced_clause,
                        on_delete_cascade: *on_delete_cascade,
                        on_update_cascade: *on_update_cascade,
                        has_explicit_on_delete: *has_explicit_on_delete,
                        on_delete_restrict: *on_delete_restrict,
                        on_update_restrict: *on_update_restrict,
                        is_deferrable: *is_deferrable,
                        unsupported_period_action: unsupported_period_action.clone(),
                        inline_with_add_column: false,
                    }
                }
                AlterTableActionFact::AlterConstraint {
                    name,
                    deferrable,
                    initially_deferred,
                    enforced,
                    inherit,
                } => AlterTableActionMutation::AlterConstraint {
                    name: name.clone(),
                    deferrable: *deferrable,
                    initially_deferred: *initially_deferred,
                    enforced: *enforced,
                    inherit: *inherit,
                },
                AlterTableActionFact::RenameConstraint { old_name, new_name } => {
                    AlterTableActionMutation::RenameConstraint {
                        old_name: old_name.clone(),
                        new_name: new_name.clone(),
                    }
                }
                AlterTableActionFact::DropConstraint {
                    name,
                    if_exists,
                    cascade,
                } => AlterTableActionMutation::DropConstraint {
                    name: name.clone(),
                    if_exists: *if_exists,
                    cascade: *cascade,
                },
                AlterTableActionFact::AddCheckConstraint {
                    constraint_name,
                    definition,
                    expr,
                    columns,
                    columns_complete,
                    not_valid,
                    not_enforced,
                    has_enforced_clause,
                    has_subquery,
                    is_deferrable,
                    no_inherit,
                } => AlterTableActionMutation::AddCheckConstraint {
                    constraint_name: constraint_name.clone(),
                    definition: definition.clone(),
                    expr: expr.clone(),
                    columns: columns.clone(),
                    columns_complete: *columns_complete,
                    not_valid: *not_valid,
                    not_enforced: *not_enforced,
                    has_enforced_clause: *has_enforced_clause,
                    has_subquery: *has_subquery,
                    is_deferrable: *is_deferrable,
                    no_inherit: *no_inherit,
                },
                AlterTableActionFact::AddUniqueConstraint {
                    constraint_name,
                    columns,
                    using_index,
                    nulls_not_distinct,
                    without_overlaps,
                    is_deferrable,
                } => AlterTableActionMutation::AddUniqueConstraint {
                    constraint_name: constraint_name.clone(),
                    columns: columns.clone(),
                    using_index: using_index
                        .as_ref()
                        .map(|name| Self::resolve_constraint_index_name(name, &id)),
                    nulls_not_distinct: *nulls_not_distinct,
                    without_overlaps: *without_overlaps,
                    is_deferrable: *is_deferrable,
                },
                AlterTableActionFact::AddPrimaryKeyConstraint {
                    constraint_name,
                    columns,
                    using_index,
                    without_overlaps,
                    is_deferrable,
                } => AlterTableActionMutation::AddPrimaryKeyConstraint {
                    constraint_name: constraint_name.clone(),
                    columns: columns.clone(),
                    using_index: using_index
                        .as_ref()
                        .map(|name| Self::resolve_constraint_index_name(name, &id)),
                    without_overlaps: *without_overlaps,
                    is_deferrable: *is_deferrable,
                },
                AlterTableActionFact::AddExcludeConstraint {
                    constraint_name,
                    using_method,
                    columns,
                    referenced_columns,
                    columns_complete,
                    not_enforced,
                } => AlterTableActionMutation::AddExcludeConstraint {
                    constraint_name: constraint_name.clone(),
                    using_method: using_method.clone(),
                    columns: columns.clone(),
                    referenced_columns: referenced_columns.clone(),
                    columns_complete: *columns_complete,
                    not_enforced: *not_enforced,
                },
                AlterTableActionFact::SetNotNull { column } => {
                    AlterTableActionMutation::SetNotNull {
                        column: column.clone(),
                    }
                }
                AlterTableActionFact::AddNotNullConstraint {
                    constraint_name,
                    column,
                    not_valid,
                    no_inherit,
                } => AlterTableActionMutation::AddNotNullConstraint {
                    constraint_name: constraint_name.clone(),
                    column: column.clone(),
                    not_valid: *not_valid,
                    no_inherit: *no_inherit,
                },
                AlterTableActionFact::DropNotNull { column } => {
                    AlterTableActionMutation::DropNotNull {
                        column: column.clone(),
                    }
                }
                AlterTableActionFact::SetType {
                    column,
                    ty,
                    has_using,
                    using_is_identity_cast,
                    has_collation,
                } => AlterTableActionMutation::SetType {
                    column: column.clone(),
                    ty: ty.clone(),
                    has_using: *has_using,
                    using_is_identity_cast: *using_is_identity_cast,
                    has_collation: *has_collation,
                },
                AlterTableActionFact::SetDefault { column, default } => {
                    AlterTableActionMutation::SetDefault {
                        column: column.clone(),
                        default: default.clone(),
                    }
                }
                AlterTableActionFact::AddIdentity {
                    column,
                    generation,
                    identity_sequence,
                } => AlterTableActionMutation::AddIdentity {
                    column: column.clone(),
                    generation: *generation,
                    identity_sequence: Self::resolve_identity_sequence_options(
                        identity_sequence,
                        id.schema == "pg_temp",
                        state,
                    ),
                },
                AlterTableActionFact::DropIdentity { column, if_exists } => {
                    AlterTableActionMutation::DropIdentity {
                        column: column.clone(),
                        if_exists: *if_exists,
                    }
                }
                AlterTableActionFact::SetIdentityGeneration {
                    column,
                    generation,
                    sequence_options,
                } => AlterTableActionMutation::SetIdentityGeneration {
                    column: column.clone(),
                    generation: *generation,
                    sequence_options: Self::resolve_sequence_options(sequence_options, state),
                },
                AlterTableActionFact::ValidateConstraint { constraint_name } => {
                    AlterTableActionMutation::ValidateConstraint {
                        constraint_name: constraint_name.clone(),
                    }
                }
                AlterTableActionFact::AttachPartition { child, strategy, bound } => {
                    AlterTableActionMutation::AttachPartition {
                        child: Self::resolve_relation_lookup_name(child, state),
                        strategy: strategy.clone(),
                        bound: bound.clone(),
                    }
                }
                AlterTableActionFact::DetachPartition { child, mode } => {
                    AlterTableActionMutation::DetachPartition {
                        child: Self::resolve_relation_lookup_name(child, state),
                        mode: *mode,
                    }
                }
                AlterTableActionFact::SetStorage { column, mode } => {
                    AlterTableActionMutation::SetStorage {
                        column: column.clone(),
                        mode: mode.clone(),
                    }
                }
                AlterTableActionFact::SetCompression { column, method } => {
                    AlterTableActionMutation::SetCompression {
                        column: column.clone(),
                        method: method.clone(),
                    }
                }
                AlterTableActionFact::SetStatistics { column, target } => {
                    AlterTableActionMutation::SetStatistics {
                        column: column.clone(),
                        target: *target,
                    }
                }
                AlterTableActionFact::DropExpression { column, if_exists } => {
                    AlterTableActionMutation::DropGeneratedExpression {
                        column: column.clone(),
                        if_exists: *if_exists,
                    }
                }
                AlterTableActionFact::SetAccessMethod { access_method } => {
                    AlterTableActionMutation::SetAccessMethod {
                        access_method: access_method.clone(),
                    }
                }
                AlterTableActionFact::DisableTrigger { trigger_name } => {
                    AlterTableActionMutation::DisableTrigger {
                        trigger_name: trigger_name.clone(),
                    }
                }
                AlterTableActionFact::EnableTrigger { trigger_name } => {
                    AlterTableActionMutation::EnableTrigger {
                        trigger_name: trigger_name.clone(),
                    }
                }
                AlterTableActionFact::EnableAlwaysTrigger { trigger_name } => {
                    AlterTableActionMutation::SetTriggerMode {
                        trigger_name: trigger_name.clone(),
                        mode: crate::_internal::model::trigger::TriggerEnableMode::Always,
                    }
                }
                AlterTableActionFact::EnableReplicaTrigger { trigger_name } => {
                    AlterTableActionMutation::SetTriggerMode {
                        trigger_name: trigger_name.clone(),
                        mode: crate::_internal::model::trigger::TriggerEnableMode::Replica,
                    }
                }
                AlterTableActionFact::SetRuleMode { rule_name, mode } => {
                    AlterTableActionMutation::SetRuleMode {
                        rule_name: rule_name.clone(),
                        mode: match mode {
                            crate::_internal::analysis::facts::RuleEnableModeFact::Origin => {
                                crate::_internal::model::relation::RuleEnableMode::Origin
                            }
                            crate::_internal::analysis::facts::RuleEnableModeFact::Disabled => {
                                crate::_internal::model::relation::RuleEnableMode::Disabled
                            }
                            crate::_internal::analysis::facts::RuleEnableModeFact::Replica => {
                                crate::_internal::model::relation::RuleEnableMode::Replica
                            }
                            crate::_internal::analysis::facts::RuleEnableModeFact::Always => {
                                crate::_internal::model::relation::RuleEnableMode::Always
                            }
                        },
                    }
                }
                AlterTableActionFact::SetTablespace { tablespace } => {
                    AlterTableActionMutation::SetTablespace {
                        tablespace: tablespace.clone(),
                    }
                }
                AlterTableActionFact::SetLogged => AlterTableActionMutation::SetPersistence {
                    persistence: crate::_internal::model::relation::Persistence::Permanent,
                },
                AlterTableActionFact::SetUnlogged => AlterTableActionMutation::SetPersistence {
                    persistence: crate::_internal::model::relation::Persistence::Unlogged,
                },
                AlterTableActionFact::ClusterOn { index } => AlterTableActionMutation::SetCluster {
                    index: Some(Self::resolve_constraint_index_name(index, &id)),
                },
                AlterTableActionFact::SetWithoutCluster => {
                    AlterTableActionMutation::SetCluster { index: None }
                }
                AlterTableActionFact::ReplicaIdentity { option } => {
                    AlterTableActionMutation::SetReplicaIdentity {
                        option: match option {
                            crate::_internal::analysis::facts::ReplicaIdentityFact::Default =>
                                crate::_internal::analysis::mutations::ReplicaIdentityMutation::Default,
                            crate::_internal::analysis::facts::ReplicaIdentityFact::Full =>
                                crate::_internal::analysis::mutations::ReplicaIdentityMutation::Full,
                            crate::_internal::analysis::facts::ReplicaIdentityFact::Nothing =>
                                crate::_internal::analysis::mutations::ReplicaIdentityMutation::Nothing,
                            crate::_internal::analysis::facts::ReplicaIdentityFact::UsingIndex(index) =>
                                crate::_internal::analysis::mutations::ReplicaIdentityMutation::UsingIndex(
                                    Self::resolve_constraint_index_name(index, &id),
                                ),
                        },
                    }
                }
                AlterTableActionFact::ForceRls => {
                    AlterTableActionMutation::SetForceRowSecurity { enabled: true }
                }
                AlterTableActionFact::NoForceRls => {
                    AlterTableActionMutation::SetForceRowSecurity { enabled: false }
                }
                AlterTableActionFact::EnableRls => {
                    AlterTableActionMutation::SetRowSecurity { enabled: true }
                }
                AlterTableActionFact::DisableRls => {
                    AlterTableActionMutation::SetRowSecurity { enabled: false }
                }
                AlterTableActionFact::SetExpression { column, expr, expression_sql } => {
                    AlterTableActionMutation::SetGeneratedExpression {
                        column: column.clone(),
                        expr: expr.clone(),
                        expression_sql: expression_sql.clone(),
                    }
                }
                AlterTableActionFact::InheritTable { parent } => {
                    AlterTableActionMutation::InheritTable {
                        parent: Self::resolve_relation_lookup_name(parent, state),
                    }
                }
                AlterTableActionFact::NoInheritTable { parent } => {
                    AlterTableActionMutation::NoInheritTable {
                        parent: Self::resolve_relation_lookup_name(parent, state),
                    }
                }
                AlterTableActionFact::OfType { type_name } => {
                    AlterTableActionMutation::SetOfType {
                        type_id: Some(Self::resolve_type_lookup_name(type_name, state)),
                    }
                }
                AlterTableActionFact::NotOf => AlterTableActionMutation::SetOfType { type_id: None },
                AlterTableActionFact::SetOptions { column, attributes } => {
                    AlterTableActionMutation::SetColumnOptions {
                        column: column.clone(),
                        attributes: attributes.clone(),
                    }
                }
                AlterTableActionFact::ResetOptions { column, attributes } => {
                    AlterTableActionMutation::ResetColumnOptions {
                        column: column.clone(),
                        attributes: attributes.clone(),
                    }
                }
                AlterTableActionFact::SetTableOptions { attributes } => {
                    AlterTableActionMutation::SetTableOptions {
                        attributes: attributes.clone(),
                    }
                }
                AlterTableActionFact::ResetTableOptions { attributes } => {
                    AlterTableActionMutation::ResetTableOptions {
                        attributes: attributes.clone(),
                    }
                }
                AlterTableActionFact::Inherit { .. } | AlterTableActionFact::NoInherit { .. } => {
                    AlterTableActionMutation::AlterColumnInheritance
                }
                AlterTableActionFact::MergePartitions { sources, target } => {
                    let resolved_sources = sources
                        .iter()
                        .map(|src| Self::resolve_relation_lookup_name(src, state))
                        .collect();
                    let resolved_target = if let Some(schema) = &target.schema {
                        ObjectId::new(schema.resolve(), target.name.resolve())
                    } else {
                        ObjectId::new(id.schema.clone(), target.name.resolve())
                    };
                    AlterTableActionMutation::MergePartitions {
                        sources: resolved_sources,
                        target: resolved_target,
                    }
                }
                AlterTableActionFact::SplitPartition { source, targets } => {
                    let resolved_source = Self::resolve_relation_lookup_name(source, state);
                    let resolved_targets = targets
                        .iter()
                        .map(|t| {
                            let target_id = if let Some(schema) = &t.name.schema {
                                ObjectId::new(schema.resolve(), t.name.name.resolve())
                            } else {
                                ObjectId::new(id.schema.clone(), t.name.name.resolve())
                            };
                            crate::_internal::analysis::mutations::SplitPartitionTargetMutation {
                                id: target_id,
                                bound: t.bound.clone(),
                            }
                        })
                        .collect();
                    AlterTableActionMutation::SplitPartition {
                        source: resolved_source,
                        targets: resolved_targets,
                    }
                }
                AlterTableActionFact::OwnerTo { new_owner } => AlterTableActionMutation::OwnerTo {
                    new_owner: new_owner.clone(),
                },
            };
            mutations.push(Mutation::AlterTable(AlterTable {
                id: id.clone(),
                only,
                if_exists,
                action,
            }));
        }
        if !deferred_inline_non_fks.is_empty() {
            for inline in
                Self::resolve_alter_table(table_name, only, true, &deferred_inline_non_fks, state)
            {
                mutations.push(inline);
            }
        }
        if !deferred_inline_fks.is_empty() {
            for mut inline in
                Self::resolve_alter_table(table_name, only, true, &deferred_inline_fks, state)
            {
                if let Mutation::AlterTable(alter) = &mut inline
                    && let AlterTableActionMutation::AddForeignKey {
                        inline_with_add_column,
                        ..
                    } = &mut alter.action
                {
                    *inline_with_add_column = true;
                }
                mutations.push(inline);
            }
        }
        mutations
    }

    pub(super) fn resolve_drop_table(
        names: &[QualifiedName],
        if_exists: bool,
        cascade: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropTable(DropTable {
            ids: names
                .iter()
                .map(|name| Self::resolve_relation_lookup_name(name, state))
                .collect(),
            if_exists,
            cascade,
        })
    }

    pub(super) fn resolve_drop_view(
        names: &[QualifiedName],
        if_exists: bool,
        cascade: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropView(DropViewMutation {
            ids: names
                .iter()
                .map(|name| Self::resolve_relation_lookup_name(name, state))
                .collect(),
            if_exists,
            cascade,
        })
    }

    pub(super) fn resolve_drop_materialized_view(
        names: &[QualifiedName],
        if_exists: bool,
        cascade: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropMaterializedView(DropMaterializedViewMutation {
            ids: names
                .iter()
                .map(|name| Self::resolve_relation_lookup_name(name, state))
                .collect(),
            if_exists,
            cascade,
        })
    }

    pub(super) fn resolve_drop_indexes(
        names: &[QualifiedName],
        if_exists: bool,
        concurrently: bool,
        cascade: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropIndex(DropIndex {
            ids: names
                .iter()
                .map(|name| Self::resolve_relation_lookup_name(name, state))
                .collect(),
            if_exists,
            concurrently,
            cascade,
        })
    }

    fn resolve_identity_sequence_options(
        options: &crate::_internal::analysis::facts::IdentitySequenceOptionsFact,
        is_temp_table: bool,
        state: &AnalysisState,
    ) -> IdentitySequenceOptionsMutation {
        IdentitySequenceOptionsMutation {
            data_type: options.data_type.clone(),
            start_value: options.start_value,
            increment: options.increment,
            min_value: options.min_value,
            max_value: options.max_value,
            cache_size: options.cache_size,
            cycle: options.cycle,
            persistence: options.persistence,
            sequence_name: options.sequence_name.as_ref().map(|name| {
                if is_temp_table && name.schema.is_none() {
                    ObjectId::new("pg_temp", name.name.resolve())
                } else {
                    Self::resolve_creation_name(name, state)
                }
            }),
            duplicate_option: options.duplicate_option.clone(),
        }
    }

    /// Resolves a `REINDEX` fact (`INDEX`, `TABLE`, `SCHEMA`, `DATABASE`, or `SYSTEM`).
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

    /// Resolves a `CREATE INDEX` fact, placing unqualified index names into the target table's schema.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_index(
        name: &QualifiedName,
        explicit_name: bool,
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
        has_bare_literal_key: bool,
        key_orders: &[IndexOrder],
        key_opclasses: &[Option<WrittenName>],
        key_collations: &[Option<WrittenName>],
        included_columns: &[String],
        tablespace: &Option<String>,
        options: &[crate::_internal::analysis::facts::AttributeFact],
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
            explicit_name,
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
            has_bare_literal_key,
            key_orders: key_orders.to_vec(),
            key_opclasses: key_opclasses.to_vec(),
            key_collations: key_collations.to_vec(),
            included_columns: included_columns.to_vec(),
            tablespace: tablespace.clone(),
            options: options.to_vec(),
        })
    }

    /// Resolves an `ALTER INDEX` fact and its subcommands (rename, tablespace, partition attach, extension dependency, statistics, options).
    #[allow(clippy::too_many_arguments)]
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
}
