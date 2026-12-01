use super::*;
use crate::_internal::analysis::facts::{AggregateBindingFact, AggregateScopeFact};
use std::collections::HashSet;

impl AstVisitor {
    fn extract_policy_roles(
        policy_roles: Option<ast::PolicyRoles>,
    ) -> Vec<crate::_internal::analysis::facts::RoleFact> {
        let Some(policy_roles) = policy_roles else {
            return Vec::new();
        };
        policy_roles
            .role_ref_list()
            .map(|rrl| rrl.role_refs().map(|r| Self::extract_role(&r)).collect())
            .unwrap_or_default()
    }

    fn extract_policy_expr_columns(
        expr: Option<ast::Expr>,
        table: &QualifiedName,
    ) -> Option<Vec<String>> {
        let expr = expr?;
        let scope = AggregateScopeFact {
            bindings: vec![AggregateBindingFact {
                alias: table.name.resolve(),
                relation: Some(table.clone()),
                column_aliases: Vec::new(),
            }],
            unknown: false,
        };
        let empty_ctes = HashSet::new();
        let mut refs = Vec::new();
        Self::collect_scoped_dml_expr_columns(expr.syntax(), table, &scope, &empty_ctes, &mut refs);
        let mut cols = Vec::new();
        for r in refs {
            if &r.relation != table {
                continue;
            }
            if let Some(col) = r.column {
                let stripped = col
                    .strip_prefix("\0?*")
                    .or_else(|| col.strip_prefix("\0?~"))
                    .unwrap_or(&col);
                if !stripped.starts_with('\0') && !cols.contains(&stripped.to_string()) {
                    cols.push(stripped.to_string());
                }
            }
        }
        Some(cols)
    }

    pub(super) fn extract_create_policy(node: &CreatePolicy) -> Option<StatementFact> {
        let semantics_complete = node.policy_roles().is_none()
            && node.using_expr_clause().is_none()
            && node.with_check_expr_clause().is_none();
        let name_token = node.policy()?.ident_token()?;
        let name = Self::resolve_identifier_token(name_token.text());
        let path = node.on_table()?.table_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;

        let permissive = if let Some(as_type) = node.as_policy_type() {
            as_type
                .ident_token()
                .map(|t| t.text().to_lowercase())
                .map(|t| t == "permissive")
                .unwrap_or(true)
        } else {
            true
        };

        let command = match node.policy_command().and_then(|command| command.command()) {
            Some(ast::PolicyCommandKind::PolicyCommandSelect(_)) => {
                crate::_internal::analysis::facts::PolicyCommand::Select
            }
            Some(ast::PolicyCommandKind::PolicyCommandInsert(_)) => {
                crate::_internal::analysis::facts::PolicyCommand::Insert
            }
            Some(ast::PolicyCommandKind::PolicyCommandUpdate(_)) => {
                crate::_internal::analysis::facts::PolicyCommand::Update
            }
            Some(ast::PolicyCommandKind::PolicyCommandDelete(_)) => {
                crate::_internal::analysis::facts::PolicyCommand::Delete
            }
            Some(ast::PolicyCommandKind::PolicyCommandAll(_)) | None => {
                crate::_internal::analysis::facts::PolicyCommand::All
            }
        };

        let roles = Self::extract_policy_roles(node.policy_roles());
        let using_columns = Self::extract_policy_expr_columns(
            node.using_expr_clause().and_then(|u| u.expr()),
            &table,
        );
        let check_columns = Self::extract_policy_expr_columns(
            node.with_check_expr_clause().and_then(|c| c.expr()),
            &table,
        );

        Some(StatementFact::CreatePolicy {
            name,
            table,
            permissive,
            command,
            roles,
            using_columns,
            check_columns,
            semantics_complete,
        })
    }

    pub(super) fn extract_alter_policy(node: &ast::AlterPolicy) -> Option<StatementFact> {
        let name_token = node.policy_ref()?.ident_token()?;
        let name = Self::resolve_identifier_token(name_token.text());
        let path = node.on_table()?.table_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        let action = match node.action()? {
            ast::AlterPolicyAction::PolicyRenameTo(rename) => {
                let new_name =
                    Self::resolve_identifier_token(rename.policy()?.ident_token()?.text());
                crate::_internal::analysis::facts::AlterPolicyActionFact::RenameTo(new_name)
            }
            ast::AlterPolicyAction::AlterPolicyTo(to) => {
                let roles = to
                    .policy_roles()
                    .map(|pr| Self::extract_policy_roles(Some(pr)));
                let using_columns = Self::extract_policy_expr_columns(
                    to.using_expr_clause().and_then(|u| u.expr()),
                    &table,
                );
                let check_columns = Self::extract_policy_expr_columns(
                    to.with_check_expr_clause().and_then(|c| c.expr()),
                    &table,
                );
                crate::_internal::analysis::facts::AlterPolicyActionFact::AlterOptions {
                    roles,
                    using_columns,
                    check_columns,
                }
            }
        };
        Some(StatementFact::AlterPolicy(
            crate::_internal::analysis::facts::AlterPolicyFact {
                name,
                table,
                action,
            },
        ))
    }

    pub(super) fn extract_drop_policy(node: &DropPolicy) -> Option<StatementFact> {
        let path = node.on_table()?.table_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        let name_token = node.policy_ref()?.ident_token()?;
        let name = Self::resolve_identifier_token(name_token.text());
        Some(StatementFact::DropPolicy {
            name,
            table,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        })
    }

    pub(super) fn extract_create_rule(node: &ast::CreateRule) -> Option<StatementFact> {
        use crate::_internal::analysis::facts::{CreateRuleFact, RuleEventFact};
        let name = Self::resolve_identifier_token(node.rule()?.ident_token()?.text());
        let rule_on = node.rule_on()?;
        let path = rule_on.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        let event_node = rule_on.rule_event()?;
        let event = if event_node.select_token().is_some() {
            RuleEventFact::Select
        } else if event_node.insert_token().is_some() {
            RuleEventFact::Insert
        } else if event_node.update_token().is_some() {
            RuleEventFact::Update
        } else if event_node.delete_token().is_some() {
            RuleEventFact::Delete
        } else {
            let ident = event_node.ident_token()?;
            match ident.text().to_ascii_lowercase().as_str() {
                "select" => RuleEventFact::Select,
                "insert" => RuleEventFact::Insert,
                "update" => RuleEventFact::Update,
                "delete" => RuleEventFact::Delete,
                _ => return None,
            }
        };
        let is_instead = node.rule_do().is_some_and(|d| d.instead_token().is_some());
        let has_where = rule_on.where_clause().is_some();
        Some(StatementFact::CreateRule(CreateRuleFact {
            name,
            table,
            or_replace: node.or_replace().is_some(),
            event,
            is_instead,
            has_where,
        }))
    }

    pub(super) fn extract_alter_rule(node: &ast::AlterRule) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.rule_ref()?.ident_token()?.text());
        let path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        let new_name =
            Self::resolve_identifier_token(node.rule_rename_to()?.rule()?.ident_token()?.text());
        Some(StatementFact::AlterRule(
            crate::_internal::analysis::facts::AlterRuleFact {
                name,
                table,
                new_name,
            },
        ))
    }

    pub(super) fn extract_drop_rule(node: &ast::DropRule) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.rule_ref()?.ident_token()?.text());
        let path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        Some(StatementFact::DropRule(
            crate::_internal::analysis::facts::DropRuleFact {
                name,
                table,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_create_trigger(node: &CreateTrigger) -> Option<StatementFact> {
        let name_token = node.trigger()?.ident_token()?;
        let name = Self::resolve_identifier_token(name_token.text());
        let path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        let function = node
            .call_expr()
            .and_then(|call| call.expr())
            .and_then(Self::expr_to_qualified_name);
        Some(StatementFact::CreateTrigger {
            name,
            table,
            function,
            row_level: matches!(node.trigger_level(), Some(ast::TriggerLevel::ForEachRow(_))),
        })
    }

    pub(super) fn extract_drop_trigger(node: &DropTrigger) -> Option<StatementFact> {
        let trigger_token = node.trigger_ref()?.ident_token()?;
        let trigger_name = Self::resolve_identifier_token(trigger_token.text());
        let table_path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&table_path)?;
        Some(StatementFact::DropTrigger {
            name: trigger_name,
            table,
            if_exists: node.if_exists().is_some(),
        })
    }

    pub(super) fn extract_alter_trigger(node: &AlterTrigger) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.trigger_ref()?.ident_token()?.text());
        let table_path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&table_path)?;
        let ast::AlterTriggerAction::TriggerRenameTo(rename) = node.action()? else {
            return None;
        };
        let new_name = Self::resolve_identifier_token(rename.trigger()?.ident_token()?.text());
        Some(StatementFact::AlterTrigger {
            name,
            table,
            new_name,
        })
    }
}
