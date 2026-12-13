//! AST extraction for row-level security policies (`POLICY`), query rewrite rules (`RULE`),
//! table triggers (`TRIGGER`), event triggers (`EVENT TRIGGER`), storage objects
//! (`ACCESS METHOD`, `TABLESPACE`, `CLUSTER`), and `ALTER SYSTEM`.

use super::*;
use crate::_internal::analysis::facts::{AggregateBindingFact, AggregateScopeFact};
use std::collections::HashSet;

impl AstVisitor {
    /// Extract the target role list from a policy's `TO role [, ...]` clause.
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

    /// Extract column references from a policy's `USING (...)` and `WITH CHECK (...)` expressions.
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
                if col.starts_with("\0?~") {
                    continue;
                }
                let stripped = col.strip_prefix("\0?*").unwrap_or(&col);
                if !stripped.starts_with('\0') && !cols.contains(&stripped.to_string()) {
                    cols.push(stripped.to_string());
                }
            }
        }
        Some(cols)
    }

    /// Extract `CREATE POLICY`, including `AS PERMISSIVE/RESTRICTIVE`, command scope, and column references.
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
        let using_expr = node.using_expr_clause().and_then(|u| u.expr());
        let check_expr = node.with_check_expr_clause().and_then(|c| c.expr());
        let using_always_true = using_expr
            .as_ref()
            .is_some_and(Self::is_trivial_always_true);
        let check_always_true = check_expr
            .as_ref()
            .is_some_and(Self::is_trivial_always_true);
        let using_columns = Self::extract_policy_expr_columns(using_expr, &table);
        let check_columns = Self::extract_policy_expr_columns(check_expr, &table);

        Some(StatementFact::CreatePolicy {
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
        })
    }

    fn is_trivial_always_true(expr: &ast::Expr) -> bool {
        use crate::_internal::analysis::expr_ir::ExprIr;
        let ir = crate::_internal::analysis::expr_visitor::ExprVisitor::convert(expr.clone());
        fn eval_always_true(ir: &ExprIr) -> bool {
            match ir {
                ExprIr::Literal(lit) => lit.trim().eq_ignore_ascii_case("true"),
                ExprIr::UnaryOp { op, expr } if op.trim().eq_ignore_ascii_case("NOT") => {
                    matches!(expr.as_ref(), ExprIr::Literal(lit) if lit.trim().eq_ignore_ascii_case("false"))
                }
                ExprIr::BinaryOp { op, left, right } => {
                    let op_up = op.trim().to_ascii_uppercase();
                    if op_up == "OR" {
                        eval_always_true(left) || eval_always_true(right)
                    } else if op_up == "=" {
                        matches!((left.as_ref(), right.as_ref()), (ExprIr::Literal(a), ExprIr::Literal(b)) if a.trim() == b.trim() && !a.trim().eq_ignore_ascii_case("null"))
                    } else {
                        false
                    }
                }
                _ => false,
            }
        }
        eval_always_true(&ir)
    }

    /// Extract `ALTER POLICY` (`RENAME TO` or `TO` / `USING` / `WITH CHECK` updates).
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
                let using_expr = to.using_expr_clause().and_then(|u| u.expr());
                let check_expr = to.with_check_expr_clause().and_then(|c| c.expr());
                let has_using_clause = using_expr.is_some();
                let has_check_clause = check_expr.is_some();
                let using_always_false = using_expr.as_ref().is_some_and(|expr| {
                    let text = expr.syntax().text().to_string();
                    let trimmed = text.trim().trim_matches(|c| c == '(' || c == ')').trim();
                    trimmed.eq_ignore_ascii_case("false")
                });
                let using_always_true = using_expr
                    .as_ref()
                    .is_some_and(Self::is_trivial_always_true);
                let check_always_true = check_expr
                    .as_ref()
                    .is_some_and(Self::is_trivial_always_true);
                let using_columns = Self::extract_policy_expr_columns(using_expr, &table);
                let check_columns = Self::extract_policy_expr_columns(check_expr, &table);
                crate::_internal::analysis::facts::AlterPolicyActionFact::AlterOptions {
                    roles,
                    using_columns,
                    check_columns,
                    using_always_false,
                    using_always_true,
                    check_always_true,
                    has_using_clause,
                    has_check_clause,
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

    /// Extract `DROP POLICY [IF EXISTS] name ON table [CASCADE]`.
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

    /// Extract `CREATE [OR REPLACE] RULE name AS ON event TO table [WHERE ...] DO [INSTEAD] ...`.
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
        let is_do_nothing = node.rule_do().is_some_and(|d| {
            d.syntax().descendants_with_tokens().any(|el| {
                el.into_token()
                    .is_some_and(|t| t.kind() == SyntaxKind::NOTHING_KW)
            })
        });
        let has_where = rule_on.where_clause().is_some();
        Some(StatementFact::CreateRule(CreateRuleFact {
            name,
            table,
            or_replace: node.or_replace().is_some(),
            event,
            is_instead,
            has_where,
            is_do_nothing,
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

    /// Extract `CREATE [OR REPLACE] [CONSTRAINT] TRIGGER`, including its row/statement granularity,
    /// timing (`BEFORE`, `AFTER`, `INSTEAD OF`), events (`INSERT`, `UPDATE OF col`, `DELETE`, `TRUNCATE`),
    /// and `WHEN (...)` predicate columns.
    pub(super) fn extract_create_trigger(node: &CreateTrigger) -> Option<StatementFact> {
        let name_token = node.trigger()?.ident_token()?;
        let name = Self::resolve_identifier_token(name_token.text());
        let path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&path)?;
        let function = node
            .call_expr()
            .and_then(|call| call.expr())
            .and_then(Self::expr_to_qualified_name);
        use crate::_internal::model::trigger::TriggerState;
        let mut timing_event_mask = TriggerState::MASK_KNOWN;
        match node.timing() {
            Some(ast::Timing::TimingBefore(_)) => {
                timing_event_mask |= TriggerState::MASK_BEFORE;
            }
            Some(ast::Timing::TimingInsteadOf(_)) => {
                timing_event_mask |= TriggerState::MASK_INSTEAD_OF;
            }
            Some(ast::Timing::TimingAfter(_)) | None => {}
        }
        let mut has_old_table = false;
        let mut has_new_table = false;
        if let Some(ref_node) = node.referencing() {
            timing_event_mask |= TriggerState::MASK_TRANSITION_TABLES;
            let words: Vec<String> = ref_node
                .syntax()
                .descendants_with_tokens()
                .filter_map(|e| e.into_token())
                .filter(|t| {
                    !matches!(
                        t.kind(),
                        squawk_syntax::SyntaxKind::WHITESPACE | squawk_syntax::SyntaxKind::COMMENT
                    )
                })
                .map(|t| t.text().to_ascii_uppercase())
                .collect();
            for pair in words.windows(2) {
                if pair[0] == "OLD" && (pair[1] == "TABLE" || pair[1] == "AS") {
                    has_old_table = true;
                }
                if pair[0] == "NEW" && (pair[1] == "TABLE" || pair[1] == "AS") {
                    has_new_table = true;
                }
            }
        }
        let mut update_of_columns = Vec::new();
        if let Some(ev_list) = node.trigger_event_list() {
            for ev in ev_list.trigger_events() {
                match ev {
                    ast::TriggerEvent::TriggerEventInsert(_) => {
                        timing_event_mask |= TriggerState::MASK_INSERT;
                    }
                    ast::TriggerEvent::TriggerEventDelete(_) => {
                        timing_event_mask |= TriggerState::MASK_DELETE;
                    }
                    ast::TriggerEvent::TriggerEventTruncate(_) => {
                        timing_event_mask |= TriggerState::MASK_TRUNCATE;
                    }
                    ast::TriggerEvent::TriggerEventUpdate(upd) => {
                        timing_event_mask |= TriggerState::MASK_UPDATE;
                        for col in upd.column_name_refs() {
                            let col_name = Self::resolve_ast_identifier(&col);
                            if !update_of_columns.contains(&col_name) {
                                update_of_columns.push(col_name);
                            }
                        }
                    }
                }
            }
        }
        let mut when_columns = Vec::new();
        if let Some(when_expr) = node.when_condition().and_then(|w| w.expr()) {
            let scope = AggregateScopeFact {
                bindings: vec![
                    AggregateBindingFact {
                        alias: "new".to_string(),
                        relation: Some(table.clone()),
                        column_aliases: Vec::new(),
                    },
                    AggregateBindingFact {
                        alias: "old".to_string(),
                        relation: Some(table.clone()),
                        column_aliases: Vec::new(),
                    },
                ],
                unknown: false,
            };
            let empty_ctes = HashSet::new();
            let mut refs = Vec::new();
            Self::collect_scoped_dml_expr_columns(
                when_expr.syntax(),
                &table,
                &scope,
                &empty_ctes,
                &mut refs,
            );
            for r in refs {
                if r.relation != table {
                    continue;
                }
                if let Some(col) = r.column {
                    let is_unqualified = col.starts_with("\0?*") || col.starts_with("\0?~");
                    let stripped = col
                        .strip_prefix("\0?*")
                        .or_else(|| col.strip_prefix("\0?~"))
                        .unwrap_or(&col);
                    if is_unqualified && (stripped == "old" || stripped == "new") {
                        continue;
                    }
                    if !stripped.starts_with('\0') && !when_columns.contains(&stripped.to_string())
                    {
                        when_columns.push(stripped.to_string());
                    }
                }
            }
        }
        Some(StatementFact::CreateTrigger {
            name,
            table,
            function,
            row_level: matches!(node.trigger_level(), Some(ast::TriggerLevel::ForEachRow(_))),
            timing_event_mask,
            or_replace: node.or_replace().is_some(),
            update_of_columns,
            when_columns,
            has_old_table,
            has_new_table,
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

    /// Extract `ALTER TRIGGER name ON table RENAME TO new_name` or `[NO] DEPENDS ON EXTENSION`.
    pub(super) fn extract_alter_trigger(node: &AlterTrigger) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.trigger_ref()?.ident_token()?.text());
        let table_path = node.on_relation()?.relation_name_ref()?.path_ref()?;
        let table = Self::path_ref_to_qualified_name(&table_path)?;
        let action = match node.action()? {
            ast::AlterTriggerAction::TriggerRenameTo(rename) => {
                let new_name =
                    Self::resolve_identifier_token(rename.trigger()?.ident_token()?.text());
                crate::_internal::analysis::facts::AlterTriggerActionFact::RenameTo(new_name)
            }
            ast::AlterTriggerAction::DependsOnExtension(dep) => {
                let ext = Self::resolve_ast_identifier(&dep.extension_ref()?);
                crate::_internal::analysis::facts::AlterTriggerActionFact::DependsOnExtension(ext)
            }
            ast::AlterTriggerAction::NoDependsOnExtension(dep) => {
                let ext = Self::resolve_ast_identifier(&dep.extension_ref()?);
                crate::_internal::analysis::facts::AlterTriggerActionFact::NoDependsOnExtension(ext)
            }
        };
        Some(StatementFact::AlterTrigger {
            name,
            table,
            action,
        })
    }

    /// Extract `CREATE EVENT TRIGGER name ON event EXECUTE FUNCTION fn_name()`.
    pub(super) fn extract_create_event_trigger(
        node: &ast::CreateEventTrigger,
    ) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.event_trigger()?.ident_token()?.text());
        let event = Self::resolve_identifier_token(node.event()?.ident_token()?.text());
        let function = node
            .call_expr()
            .and_then(|c| c.expr())
            .and_then(Self::expr_to_qualified_name)?;
        Some(StatementFact::CreateEventTrigger(
            crate::_internal::analysis::facts::CreateEventTriggerFact {
                name,
                event,
                function,
            },
        ))
    }

    /// Extracts an `ALTER EVENT TRIGGER` statement (`DISABLE`, `ENABLE [REPLICA | ALWAYS]`, `OWNER TO`, `RENAME TO`).
    pub(super) fn extract_alter_event_trigger(
        node: &ast::AlterEventTrigger,
    ) -> Option<StatementFact> {
        use crate::_internal::analysis::facts::AlterEventTriggerActionFact;
        let name = Self::resolve_identifier_token(node.event_trigger_ref()?.ident_token()?.text());
        let action = match node.action()? {
            ast::AlterEventTriggerAction::Disable(_) => AlterEventTriggerActionFact::Disable,
            ast::AlterEventTriggerAction::Enable(_) => AlterEventTriggerActionFact::Enable,
            ast::AlterEventTriggerAction::EnableReplica(_) => {
                AlterEventTriggerActionFact::EnableReplica
            }
            ast::AlterEventTriggerAction::EnableAlways(_) => {
                AlterEventTriggerActionFact::EnableAlways
            }
            ast::AlterEventTriggerAction::OwnerTo(ot) => {
                AlterEventTriggerActionFact::OwnerTo(Self::extract_role(&ot.role_ref()?))
            }
            ast::AlterEventTriggerAction::EventTriggerRenameTo(rt) => {
                let new_name =
                    Self::resolve_identifier_token(rt.event_trigger()?.ident_token()?.text());
                AlterEventTriggerActionFact::RenameTo(new_name)
            }
        };
        Some(StatementFact::AlterEventTrigger(
            crate::_internal::analysis::facts::AlterEventTriggerFact { name, action },
        ))
    }

    pub(super) fn extract_drop_event_trigger(
        node: &ast::DropEventTrigger,
    ) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.event_trigger_ref()?.ident_token()?.text());
        Some(StatementFact::DropEventTrigger(
            crate::_internal::analysis::facts::DropEventTriggerFact {
                name,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_create_access_method(
        node: &ast::CreateAccessMethod,
    ) -> Option<StatementFact> {
        use crate::_internal::analysis::facts::{AccessMethodTypeFact, CreateAccessMethodFact};
        let name = Self::resolve_identifier_token(node.access_method()?.ident_token()?.text());
        let method_type = match node.access_method_type()? {
            ast::AccessMethodType::AccessMethodTypeTable(_) => AccessMethodTypeFact::Table,
            ast::AccessMethodType::AccessMethodTypeIndex(_) => AccessMethodTypeFact::Index,
        };
        let handler_path = node.handler_clause()?.function_name_ref()?.path_ref()?;
        let handler = Self::path_ref_to_qualified_name(&handler_path)?;
        Some(StatementFact::CreateAccessMethod(CreateAccessMethodFact {
            name,
            method_type,
            handler,
        }))
    }

    pub(super) fn extract_drop_access_method(
        node: &ast::DropAccessMethod,
    ) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.access_method_ref()?.ident_token()?.text());
        Some(StatementFact::DropAccessMethod(
            crate::_internal::analysis::facts::DropAccessMethodFact {
                name,
                if_exists: node.if_exists().is_some(),
                cascade: Self::is_cascade(node.drop_behavior()),
            },
        ))
    }

    pub(super) fn extract_create_tablespace(node: &ast::CreateTablespace) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.tablespace()?.ident_token()?.text());
        let owner = node
            .tablespace_owner()
            .and_then(|o| o.role_ref())
            .map(|r| Self::extract_role(&r));
        let location = node
            .literal()
            .and_then(|l| Self::resolve_string_literal(&l))
            .unwrap_or_default();
        Some(StatementFact::CreateTablespace(
            crate::_internal::analysis::facts::CreateTablespaceFact {
                name,
                owner,
                location,
            },
        ))
    }

    /// Extracts an `ALTER TABLESPACE` statement (`RENAME TO`, `OWNER TO`, `SET`, `RESET`).
    pub(super) fn extract_alter_tablespace(node: &ast::AlterTablespace) -> Option<StatementFact> {
        use crate::_internal::analysis::facts::AlterTablespaceActionFact;
        let name = Self::resolve_identifier_token(node.tablespace_ref()?.ident_token()?.text());
        let action = match node.action()? {
            ast::AlterTablespaceAction::TablespaceRenameTo(rt) => {
                let new_name =
                    Self::resolve_identifier_token(rt.tablespace()?.ident_token()?.text());
                AlterTablespaceActionFact::RenameTo(new_name)
            }
            ast::AlterTablespaceAction::OwnerTo(ot) => {
                AlterTablespaceActionFact::OwnerTo(Self::extract_role(&ot.role_ref()?))
            }
            ast::AlterTablespaceAction::SetOptions(so) => AlterTablespaceActionFact::SetOptions(
                Self::extract_attribute_options(so.attribute_list())?,
            ),
            ast::AlterTablespaceAction::ResetOptions(ro) => {
                AlterTablespaceActionFact::ResetOptions(Self::extract_attribute_options(
                    ro.attribute_list(),
                )?)
            }
        };
        Some(StatementFact::AlterTablespace(
            crate::_internal::analysis::facts::AlterTablespaceFact { name, action },
        ))
    }

    pub(super) fn extract_drop_tablespace(node: &ast::DropTablespace) -> Option<StatementFact> {
        let name = Self::resolve_identifier_token(node.tablespace_ref()?.ident_token()?.text());
        Some(StatementFact::DropTablespace(
            crate::_internal::analysis::facts::DropTablespaceFact {
                name,
                if_exists: node.if_exists().is_some(),
            },
        ))
    }

    /// Extract `CLUSTER [VERBOSE] [table [USING index]]`.
    pub(super) fn extract_cluster(node: &ast::Cluster) -> Option<StatementFact> {
        let verbose = node.verbose_token().is_some();
        if let Some(legacy) = node.cluster_legacy() {
            let index_name = legacy
                .index_ref()
                .and_then(|ir| ir.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                .map(|qn| qn.name.resolve());
            let table = legacy
                .on_path()
                .and_then(|op| op.table_name_ref())
                .and_then(|tr| tr.path_ref())
                .and_then(|pr| Self::path_ref_to_qualified_name(&pr));
            return Some(StatementFact::Cluster(
                crate::_internal::analysis::facts::ClusterFact {
                    table,
                    index_name,
                    verbose,
                },
            ));
        }
        let table = node
            .table_name_ref()
            .and_then(|tr| tr.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr));
        let index_name = node
            .cluster_using_index()
            .and_then(|ui| ui.index_ref())
            .and_then(|ir| ir.path_ref())
            .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
            .map(|qn| qn.name.resolve());
        Some(StatementFact::Cluster(
            crate::_internal::analysis::facts::ClusterFact {
                table,
                index_name,
                verbose,
            },
        ))
    }

    /// Extract `ALTER SYSTEM SET param = value` or `ALTER SYSTEM RESET param | ALL`.
    pub(super) fn extract_alter_system(node: &ast::AlterSystem) -> Option<StatementFact> {
        let action = match node.action()? {
            ast::AlterSystemAction::SetConfigParam(scp) => {
                let param = scp
                    .config_parameter_ref()
                    .and_then(|cpr| cpr.path_ref())
                    .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                    .map(|qn| {
                        if let Some(schema) = qn.schema {
                            format!("{}.{}", schema.resolve(), qn.name.resolve())
                        } else {
                            qn.name.resolve()
                        }
                    })
                    .unwrap_or_default();
                crate::_internal::analysis::facts::AlterRoleConfigActionFact::Set {
                    param,
                    value: None,
                    from_current: false,
                }
            }
            ast::AlterSystemAction::ResetConfigParam(rcp) => {
                let param = if rcp.all_token().is_some() {
                    None
                } else {
                    rcp.config_parameter_ref()
                        .and_then(|cpr| cpr.path_ref())
                        .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                        .map(|qn| {
                            if let Some(schema) = qn.schema {
                                format!("{}.{}", schema.resolve(), qn.name.resolve())
                            } else {
                                qn.name.resolve()
                            }
                        })
                };
                crate::_internal::analysis::facts::AlterRoleConfigActionFact::Reset { param }
            }
        };
        Some(StatementFact::AlterSystem(
            crate::_internal::analysis::facts::AlterSystemFact { action },
        ))
    }
}
