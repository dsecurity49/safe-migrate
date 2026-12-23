//! Resolution for row-level security policies, rewrite rules, table triggers, and event triggers.

use super::*;
use crate::_internal::analysis::facts::PolicyCommand;
use crate::_internal::analysis::mutations::{
    CreatePolicyMutation, CreateTriggerMutation, DropPolicyMutation, DropTriggerMutation,
    RenameTriggerMutation,
};

impl Resolver {
    /// Resolves a `CREATE POLICY` fact against its target table.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_policy(
        name: &str,
        table: &QualifiedName,
        permissive: bool,
        command: &PolicyCommand,
        roles: &[crate::_internal::analysis::facts::RoleFact],
        using_columns: &Option<Vec<String>>,
        check_columns: &Option<Vec<String>>,
        using_always_true: bool,
        check_always_true: bool,
        semantics_complete: bool,
        state: &AnalysisState,
    ) -> Mutation {
        Mutation::CreatePolicy(CreatePolicyMutation {
            name: name.to_string(),
            table: Self::resolve_relation_lookup_name(table, state),
            permissive,
            command: *command,
            roles: roles.to_vec(),
            using_columns: using_columns.clone(),
            check_columns: check_columns.clone(),
            using_always_true,
            check_always_true,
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
            is_do_nothing: fact.is_do_nothing,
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

    /// Resolves a `CREATE [OR REPLACE] TRIGGER` fact, binding both the target table and the trigger function.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_create_trigger(
        name: &str,
        table: &QualifiedName,
        function: &Option<QualifiedName>,
        row_level: bool,
        is_constraint: bool,
        timing_event_mask: u8,
        or_replace: bool,
        update_of_columns: &[String],
        when_columns: &[String],
        when_uses_old: bool,
        when_uses_new: bool,
        has_old_table: bool,
        has_new_table: bool,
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
            is_constraint,
            timing_event_mask,
            or_replace,
            update_of_columns: update_of_columns.to_vec(),
            when_columns: when_columns.to_vec(),
            when_uses_old,
            when_uses_new,
            has_old_table,
            has_new_table,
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

    /// Resolves an `ALTER TRIGGER` fact (`RENAME TO` or `[NO] DEPENDS ON EXTENSION`).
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
}
