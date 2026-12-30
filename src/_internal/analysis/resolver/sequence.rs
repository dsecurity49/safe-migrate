//! Resolution for sequence DDL (`CREATE/ALTER/DROP SEQUENCE`), including `OWNED BY` table references.

use super::Resolver;
use crate::_internal::analysis::facts::AlterSequenceActionFact;
use crate::_internal::analysis::mutations::{
    AlterSequenceActionMutation, AlterSequenceMutation, CreateSequenceMutation,
    DropSequenceMutation, Mutation, SequenceOptionMutation,
};
use crate::_internal::analysis::state::AnalysisState;
use crate::_internal::ast::identifiers::{ObjectId, QualifiedName};

impl Resolver {
    /// Resolves the target table in a sequence `OWNED BY table.column` clause.
    fn resolve_owned_by(
        owned_by: &Option<(QualifiedName, String)>,
        state: &AnalysisState,
    ) -> Option<(ObjectId, String)> {
        owned_by.as_ref().map(|(table_name, column)| {
            (
                Self::resolve_relation_lookup_name(table_name, state),
                column.clone(),
            )
        })
    }

    /// Resolves a `CREATE SEQUENCE` fact.
    pub(super) fn resolve_create_sequence(
        name: &QualifiedName,
        if_not_exists: bool,
        owned_by: &Option<(QualifiedName, String)>,
        persistence: &crate::_internal::analysis::facts::PersistenceFact,
        options: &crate::_internal::analysis::facts::IdentitySequenceOptionsFact,
        state: &AnalysisState,
    ) -> Mutation {
        let id = if matches!(
            persistence,
            crate::_internal::analysis::facts::PersistenceFact::Temporary
        ) && name.schema.is_none()
        {
            ObjectId::new("pg_temp", name.name.resolve())
        } else {
            Self::resolve_creation_name(name, state)
        };
        Mutation::CreateSequence(CreateSequenceMutation {
            id,
            if_not_exists,
            owned_by: Self::resolve_owned_by(owned_by, state),
            persistence: match persistence {
                crate::_internal::analysis::facts::PersistenceFact::Permanent => {
                    crate::_internal::model::sequence::SequencePersistence::Permanent
                }
                crate::_internal::analysis::facts::PersistenceFact::Temporary => {
                    crate::_internal::model::sequence::SequencePersistence::Temporary
                }
                crate::_internal::analysis::facts::PersistenceFact::Unlogged => {
                    crate::_internal::model::sequence::SequencePersistence::Unlogged
                }
            },
            options: crate::_internal::analysis::mutations::IdentitySequenceOptionsMutation {
                data_type: options.data_type.clone(),
                start_value: options.start_value,
                increment: options.increment,
                min_value: options.min_value,
                max_value: options.max_value,
                cache_size: options.cache_size,
                cycle: options.cycle,
                persistence: options.persistence,
                sequence_name: None,
                duplicate_option: options.duplicate_option.clone(),
            },
        })
    }

    pub(super) fn resolve_sequence_options(
        options: &[crate::_internal::analysis::facts::SequenceOptionFact],
        state: &AnalysisState,
    ) -> Vec<SequenceOptionMutation> {
        use crate::_internal::analysis::facts::SequenceOptionFact;
        options
            .iter()
            .map(|option| match option {
                SequenceOptionFact::As(data_type) => SequenceOptionMutation::As(data_type.clone()),
                SequenceOptionFact::Cache(value) => SequenceOptionMutation::Cache(*value),
                SequenceOptionFact::Cycle(value) => SequenceOptionMutation::Cycle(*value),
                SequenceOptionFact::Increment(value) => SequenceOptionMutation::Increment(*value),
                SequenceOptionFact::Logged(value) => SequenceOptionMutation::Logged(*value),
                SequenceOptionFact::MaxValue(value) => SequenceOptionMutation::MaxValue(*value),
                SequenceOptionFact::MinValue(value) => SequenceOptionMutation::MinValue(*value),
                SequenceOptionFact::OwnedBy(owned_by) => {
                    SequenceOptionMutation::OwnedBy(Self::resolve_owned_by(owned_by, state))
                }
                SequenceOptionFact::SequenceName(name) => {
                    SequenceOptionMutation::SequenceName(name.clone())
                }
                SequenceOptionFact::Start(value) => SequenceOptionMutation::Start(*value),
                SequenceOptionFact::Restart(value) => SequenceOptionMutation::Restart(*value),
            })
            .collect()
    }

    /// Resolves an `ALTER SEQUENCE` fact, including option updates, `OWNED BY`, rename, owner, and schema changes.
    pub(super) fn resolve_alter_sequence(
        name: &QualifiedName,
        if_exists: bool,
        options: &[crate::_internal::analysis::facts::SequenceOptionFact],
        action: Option<&AlterSequenceActionFact>,
        state: &AnalysisState,
    ) -> Mutation {
        let id = Self::resolve_relation_lookup_name(name, state);
        let options = Self::resolve_sequence_options(options, state);
        let action = action.map(|action| match action {
            AlterSequenceActionFact::OwnerTo(owner) => {
                AlterSequenceActionMutation::OwnerTo(owner.clone())
            }
            AlterSequenceActionFact::RenameTo(new_name) => {
                let mut new_id = ObjectId::new(&id.schema, new_name.resolve());
                new_id.inferred_schema = id.inferred_schema;
                AlterSequenceActionMutation::RenameTo(new_id)
            }
            AlterSequenceActionFact::SetSchema(schema) => {
                AlterSequenceActionMutation::SetSchema(ObjectId::new(schema, &id.name))
            }
        });
        Mutation::AlterSequence(AlterSequenceMutation {
            id,
            if_exists,
            options,
            action,
        })
    }

    /// Resolves a `DROP SEQUENCE` fact.
    pub(super) fn resolve_drop_sequence(
        names: &[QualifiedName],
        if_exists: bool,
        cascade: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::DropSequence(DropSequenceMutation {
            ids: names
                .iter()
                .map(|name| Self::resolve_relation_lookup_name(name, state))
                .collect(),
            if_exists,
            cascade,
        })
    }
}
