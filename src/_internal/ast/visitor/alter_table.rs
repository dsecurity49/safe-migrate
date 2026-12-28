//! AST extraction for `ALTER TABLE` statements and their subcommands.
//!
//! Preserves subcommand execution order so multi-action `ALTER TABLE` statements can be
//! validated and applied with PostgreSQL's subcommand-ordering rules.

use super::*;

impl AstVisitor {
    /// Turn ALTER TABLE syntax into actions, preserving their order and marking
    /// unsupported actions as opaque.
    pub(super) fn extract_alter_table(node: &AlterTable) -> Option<StatementFact> {
        let path = node.table_relation_name()?.table_name_ref()?.path_ref()?;
        let table_name = Self::path_ref_to_qualified_name(&path)?;
        let (mut actions, unsupported_action) =
            Self::extract_alter_table_actions(node.actions(), false)?;
        // The parser does not always put SET SCHEMA in the action list, so
        // fall back to the direct child when the loop did not supply one.
        for child in node.syntax().children() {
            if let Some(ss) = SetSchema::cast(child)
                && !actions
                    .iter()
                    .any(|a| matches!(a, AlterTableActionFact::SetSchema { .. }))
                && let Some(schema_ref) = ss.schema_ref()
            {
                actions.push(AlterTableActionFact::SetSchema {
                    new_schema: Self::resolve_schema_ref(&schema_ref),
                });
            }
        }
        if unsupported_action {
            return None;
        }

        Some(StatementFact::AlterTable {
            name: table_name,
            only: node.table_relation_name()?.only_token().is_some(),
            if_exists: node.if_exists().is_some(),
            actions,
        })
    }

    pub(super) fn extract_alter_table_actions(
        actions_iter: impl Iterator<Item = AlterTableAction>,
        allow_foreign_options: bool,
    ) -> Option<(Vec<AlterTableActionFact>, bool)> {
        let mut actions = Vec::new();
        let mut unsupported_action = false;

        for action in actions_iter {
            if allow_foreign_options
                && ast::AlterOptionList::cast(action.syntax().clone()).is_some()
            {
                continue;
            }
            if let Some(ap) = AttachPartition::cast(action.syntax().clone()) {
                if let Some(child) = ap
                    .table_name_ref()
                    .and_then(|tn| tn.path_ref())
                    .and_then(|p| Self::path_ref_to_qualified_name(&p))
                {
                    let strategy = match ap.partition_type() {
                        Some(PartitionType::PartitionForValuesIn(_)) => Some("LIST".to_string()),
                        Some(PartitionType::PartitionForValuesFrom(_)) => Some("RANGE".to_string()),
                        Some(PartitionType::PartitionForValuesWith(_)) => Some("HASH".to_string()),
                        Some(PartitionType::PartitionDefault(_)) | None => None,
                    };
                    let bound = ap
                        .partition_type()
                        .map(|bound| bound.syntax().text().to_string());
                    actions.push(AlterTableActionFact::AttachPartition {
                        child,
                        strategy,
                        bound,
                    });
                }
                continue;
            }
            if let Some(dp) = DetachPartition::cast(action.syntax().clone()) {
                if let Some(child) = dp
                    .table_name_ref()
                    .and_then(|tn| tn.path_ref())
                    .and_then(|p| Self::path_ref_to_qualified_name(&p))
                {
                    let mode = match dp.detach_partition_option() {
                        Some(ast::DetachPartitionOption::DetachConcurrently(_)) => {
                            crate::_internal::analysis::facts::DetachPartitionMode::Concurrently
                        }
                        Some(ast::DetachPartitionOption::DetachFinalize(_)) => {
                            crate::_internal::analysis::facts::DetachPartitionMode::Finalize
                        }
                        None => crate::_internal::analysis::facts::DetachPartitionMode::Immediate,
                    };
                    actions.push(AlterTableActionFact::DetachPartition { child, mode });
                }
                continue;
            }
            if let Some(ac) = AlterConstraint::cast(action.syntax().clone()) {
                let mut deferrable = None;
                let mut initially_deferred = None;
                let mut enforced = None;
                let mut inherit = None;
                for option in ac.constraint_options() {
                    match option {
                        ast::ConstraintOption::DeferrableConstraintOption(_) => {
                            deferrable = Some(true);
                        }
                        ast::ConstraintOption::NotDeferrableConstraintOption(_) => {
                            deferrable = Some(false);
                        }
                        ast::ConstraintOption::InitiallyDeferredConstraintOption(_) => {
                            initially_deferred = Some(true);
                        }
                        ast::ConstraintOption::InitiallyImmediateConstraintOption(_) => {
                            initially_deferred = Some(false);
                        }
                        ast::ConstraintOption::Enforced(_) => {
                            enforced = Some(true);
                        }
                        ast::ConstraintOption::NotEnforced(_) => {
                            enforced = Some(false);
                        }
                        ast::ConstraintOption::Inherit(_) => {
                            inherit = Some(true);
                        }
                        ast::ConstraintOption::NoInherit(_) => {
                            inherit = Some(false);
                        }
                        _ => {}
                    }
                }
                let name = ac
                    .constraint_name_ref()
                    .and_then(|name| name.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path))
                    .map(|name| name.name.resolve());
                actions.push(AlterTableActionFact::AlterConstraint {
                    name,
                    deferrable,
                    initially_deferred,
                    enforced,
                    inherit,
                });
                continue;
            }
            if let Some(rc) = ast::RenameConstraint::cast(action.syntax().clone()) {
                let old_name = rc
                    .constraint_name_ref()
                    .and_then(|name| name.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path))
                    .map(|name| name.name.resolve());
                let new_name = rc
                    .constraint_name()
                    .and_then(|name| name.ident_token())
                    .map(|token| Self::resolve_identifier_token(token.text()));
                if let (Some(old_name), Some(new_name)) = (old_name, new_name) {
                    actions.push(AlterTableActionFact::RenameConstraint { old_name, new_name });
                }
                continue;
            }

            match action {
                AlterTableAction::AddColumn(add) => {
                    if let Some(name) = add
                        .column_name()
                        .and_then(|n| n.ident_token())
                        .or_else(|| {
                            add.column_name().and_then(|cn| {
                                cn.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| t.kind() != SyntaxKind::WHITESPACE)
                            })
                        })
                        .map(|n| Self::resolve_identifier_token(n.text()))
                    {
                        let mut not_null = false;
                        let mut default = None;
                        let mut generation =
                            crate::_internal::analysis::facts::ColumnGeneration::Ordinary;
                        let mut identity_sequence = None;
                        let mut generated_expr = None;
                        let mut generated_expr_sql = None;
                        let mut inline_constraints = Vec::new();
                        for c in add.constraints() {
                            match c {
                                Constraint::NotNullConstraint(_) => not_null = true,
                                Constraint::NullConstraint(_) => {}
                                Constraint::PrimaryKeyConstraint(primary_key) => {
                                    not_null = true;
                                    let constraint_name = primary_key
                                        .constraint_name_clause()
                                        .and_then(|clause| clause.constraint_name())
                                        .and_then(|cn| cn.ident_token())
                                        .map(|token| Self::resolve_identifier_token(token.text()));
                                    let using_index = primary_key
                                        .using_index()
                                        .and_then(|using_index| using_index.index_ref())
                                        .and_then(|index_ref| index_ref.path_ref())
                                        .and_then(|path| Self::path_ref_to_qualified_name(&path));
                                    let is_deferrable = primary_key.constraint_options().any(|option| {
                                        matches!(
                                            option,
                                            ast::ConstraintOption::DeferrableConstraintOption(_)
                                                | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                                        )
                                    });
                                    inline_constraints.push(
                                        AlterTableActionFact::AddPrimaryKeyConstraint {
                                            constraint_name,
                                            columns: vec![name.clone()],
                                            using_index,
                                            without_overlaps: false,
                                            is_deferrable,
                                        },
                                    );
                                }
                                Constraint::UniqueConstraint(unique) => {
                                    let constraint_name = unique
                                        .constraint_name_clause()
                                        .and_then(|clause| clause.constraint_name())
                                        .and_then(|cn| cn.ident_token())
                                        .map(|token| Self::resolve_identifier_token(token.text()));
                                    let using_index = unique
                                        .using_index()
                                        .and_then(|using_index| using_index.index_ref())
                                        .and_then(|index_ref| index_ref.path_ref())
                                        .and_then(|path| Self::path_ref_to_qualified_name(&path));
                                    let nulls_not_distinct = unique
                                        .syntax()
                                        .descendants()
                                        .any(|n| ast::NullsNotDistinct::cast(n).is_some());
                                    let is_deferrable = unique.constraint_options().any(|option| {
                                        matches!(
                                            option,
                                            ast::ConstraintOption::DeferrableConstraintOption(_)
                                                | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                                        )
                                    });
                                    inline_constraints.push(
                                        AlterTableActionFact::AddUniqueConstraint {
                                            constraint_name,
                                            columns: vec![name.clone()],
                                            using_index,
                                            nulls_not_distinct,
                                            without_overlaps: false,
                                            is_deferrable,
                                        },
                                    );
                                }
                                Constraint::ReferencesConstraint(rc) => {
                                    let not_valid = rc.constraint_options().any(|option| {
                                        matches!(option, ast::ConstraintOption::NotValid(_))
                                    });
                                    let not_enforced = rc.constraint_options().any(|option| {
                                        matches!(option, ast::ConstraintOption::NotEnforced(_))
                                    });
                                    let has_enforced_clause = not_enforced
                                        || rc.constraint_options().any(|option| {
                                            matches!(option, ast::ConstraintOption::Enforced(_))
                                        });
                                    let constraint_name = rc
                                        .constraint_name_clause()
                                        .and_then(|cn| cn.constraint_name())
                                        .and_then(|cn| cn.ident_token())
                                        .map(|t| Self::resolve_identifier_token(t.text()));
                                    let Some(references) = rc
                                        .table()
                                        .and_then(|t| t.path_ref())
                                        .and_then(|path| Self::path_ref_to_qualified_name(&path))
                                    else {
                                        unsupported_action = true;
                                        continue;
                                    };
                                    let to_columns = rc
                                        .column()
                                        .and_then(|c| c.syntax().first_token())
                                        .map(|t| vec![Self::resolve_identifier_token(t.text())])
                                        .unwrap_or_default();
                                    let on_delete_cascade = rc.referential_actions().any(|a| {
                                        matches!(
                                            a,
                                            ast::ReferentialAction::OnDeleteAction(od)
                                                if matches!(od.ref_action(), Some(ast::RefAction::Cascade(_)))
                                        )
                                    });
                                    let on_update_cascade = rc.referential_actions().any(|a| {
                                        matches!(
                                            a,
                                            ast::ReferentialAction::OnUpdateAction(ou)
                                                if matches!(ou.ref_action(), Some(ast::RefAction::Cascade(_)))
                                        )
                                    });
                                    let has_explicit_on_delete =
                                        rc.referential_actions().any(|a| {
                                            matches!(a, ast::ReferentialAction::OnDeleteAction(_))
                                        });
                                    let on_delete_restrict = rc.referential_actions().any(|a| {
                                        matches!(
                                            a,
                                            ast::ReferentialAction::OnDeleteAction(od)
                                                if matches!(od.ref_action(), Some(ast::RefAction::Restrict(_)))
                                        )
                                    });
                                    let on_update_restrict = rc.referential_actions().any(|a| {
                                        matches!(
                                            a,
                                            ast::ReferentialAction::OnUpdateAction(ou)
                                                if matches!(ou.ref_action(), Some(ast::RefAction::Restrict(_)))
                                        )
                                    });
                                    let is_deferrable = rc.constraint_options().any(|option| {
                                        matches!(
                                            option,
                                            ast::ConstraintOption::DeferrableConstraintOption(_)
                                                | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                                        )
                                    });
                                    inline_constraints.push(AlterTableActionFact::AddForeignKey {
                                        constraint_name,
                                        references,
                                        from_columns: vec![name.clone()],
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
                                        unsupported_period_action: None,
                                    });
                                }
                                Constraint::CheckConstraint(cc) => {
                                    let not_valid = cc.constraint_options().any(|option| {
                                        matches!(option, ast::ConstraintOption::NotValid(_))
                                    });
                                    let not_enforced = cc.constraint_options().any(|option| {
                                        matches!(option, ast::ConstraintOption::NotEnforced(_))
                                    });
                                    let has_enforced_clause = not_enforced
                                        || cc.constraint_options().any(|option| {
                                            matches!(option, ast::ConstraintOption::Enforced(_))
                                        });
                                    let constraint_name = cc
                                        .constraint_name_clause()
                                        .and_then(|cn| cn.constraint_name())
                                        .and_then(|cn| cn.ident_token())
                                        .map(|t| Self::resolve_identifier_token(t.text()));
                                    let has_subquery = cc.expr().is_some_and(|e| {
                                        e.syntax()
                                            .descendants()
                                            .any(|n| n.kind() == SyntaxKind::SELECT)
                                    });
                                    let is_deferrable = cc.constraint_options().any(|option| {
                                        matches!(
                                            option,
                                            ast::ConstraintOption::DeferrableConstraintOption(_)
                                                | ast::ConstraintOption::NotDeferrableConstraintOption(_)
                                                | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                                                | ast::ConstraintOption::InitiallyImmediateConstraintOption(_)
                                        )
                                    });
                                    let Some(expr_node) = cc.expr() else {
                                        unsupported_action = true;
                                        continue;
                                    };
                                    let definition = expr_node.syntax().text().to_string();
                                    let expr =
                                        crate::_internal::analysis::expr_visitor::ExprVisitor::convert(expr_node);
                                    let (columns, columns_complete) =
                                        Self::expr_columns_with_completeness(expr.clone());
                                    inline_constraints.push(
                                        AlterTableActionFact::AddCheckConstraint {
                                            constraint_name,
                                            definition,
                                            expr: Some(expr),
                                            columns,
                                            columns_complete,
                                            not_valid,
                                            not_enforced,
                                            has_enforced_clause,
                                            has_subquery,
                                            is_deferrable,
                                            no_inherit: cc.constraint_options().any(|option| {
                                                matches!(
                                                    option,
                                                    ast::ConstraintOption::NoInherit(_)
                                                )
                                            }),
                                        },
                                    );
                                }
                                Constraint::DefaultConstraint(dc) => {
                                    default = dc.expr().map(|e| {
                                        if e.syntax()
                                            .descendants()
                                            .any(|n| n.kind() == SyntaxKind::SELECT)
                                        {
                                            crate::_internal::analysis::expr_ir::ExprIr::Sentinel(
                                                "subquery".to_string(),
                                            )
                                        } else {
                                            crate::_internal::analysis::expr_visitor::ExprVisitor::convert(e)
                                        }
                                    });
                                }
                                Constraint::GeneratedConstraint(generated)
                                    if matches!(
                                        generated.generated_as(),
                                        Some(ast::GeneratedAs::GeneratedIdentity(_))
                                    ) =>
                                {
                                    let Some(ast::GeneratedAs::GeneratedIdentity(identity)) =
                                        generated.generated_as()
                                    else {
                                        unreachable!("guard requires an identity clause")
                                    };
                                    generation = match identity.generated_when() {
                                        Some(ast::GeneratedWhen::GeneratedAlways(_)) => crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways,
                                        Some(ast::GeneratedWhen::GeneratedByDefault(_)) => crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault,
                                        None => return None,
                                    };
                                    identity_sequence =
                                        Some(Box::new(Self::identity_sequence_options(&identity)?));
                                    not_null = true;
                                }
                                Constraint::GeneratedConstraint(generated)
                                    if matches!(
                                        generated.generated_as(),
                                        Some(ast::GeneratedAs::GeneratedStored(_))
                                    ) =>
                                {
                                    generation = match generated.generated_as() {
                                        Some(ast::GeneratedAs::GeneratedStored(stored)) => match stored.generated_kind() {
                                            Some(ast::GeneratedKind::Stored(_)) => crate::_internal::analysis::facts::ColumnGeneration::GeneratedStored,
                                            Some(ast::GeneratedKind::Virtual(_)) | None => crate::_internal::analysis::facts::ColumnGeneration::GeneratedVirtual,
                                        },
                                        _ => unreachable!("guard requires a generated expression"),
                                    };
                                    generated_expr_sql = match generated.generated_as() {
                                        Some(ast::GeneratedAs::GeneratedStored(stored)) => stored
                                            .expr()
                                            .map(|expr| expr.syntax().text().to_string()),
                                        _ => None,
                                    };
                                    generated_expr = match generated.generated_as() {
                                        Some(ast::GeneratedAs::GeneratedStored(stored)) => stored.expr().map(crate::_internal::analysis::expr_visitor::ExprVisitor::convert),
                                        _ => None,
                                    };
                                }
                                _ => {
                                    unsupported_action = true;
                                }
                            }
                        }
                        actions.push(AlterTableActionFact::AddColumn {
                            name,
                            ty: add.ty().map(|t| t.syntax().text().to_string()),
                            if_not_exists: add.if_not_exists().is_some(),
                            not_null,
                            default,
                            generation: if Self::is_serial_type(add.ty()) {
                                crate::_internal::analysis::facts::ColumnGeneration::Serial
                            } else {
                                generation
                            },
                            identity_sequence,
                            generated_expr,
                            generated_expr_sql,
                            inline_constraints,
                        });
                    }
                }
                AlterTableAction::DropColumn(drop) => {
                    if let Some(name) = drop
                        .column_name_ref()
                        .and_then(|n| n.ident_token())
                        .or_else(|| {
                            drop.column_name_ref().and_then(|cnr| {
                                cnr.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| t.kind() != SyntaxKind::WHITESPACE)
                            })
                        })
                        .map(|n| Self::resolve_identifier_token(n.text()))
                    {
                        actions.push(AlterTableActionFact::DropColumn {
                            name,
                            if_exists: drop.if_exists().is_some(),
                            cascade: Self::is_cascade(drop.drop_behavior()),
                        });
                    }
                }
                AlterTableAction::RenameColumn(rc) => {
                    let from_ident = rc
                        .column_name_ref()
                        .and_then(|nr| nr.ident_token())
                        .map(|nr| Self::identifier_from_token(nr.text()))
                        .or_else(|| {
                            rc.syntax()
                                .descendants()
                                .find_map(NameRef::cast)
                                .map(|nr| Self::identifier_from_name(nr.text(), nr.is_quoted()))
                        })
                        .or_else(|| {
                            rc.column_name_ref().and_then(|cnr| {
                                cnr.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| t.kind() != SyntaxKind::WHITESPACE)
                                    .map(|t| Self::identifier_from_token(t.text()))
                            })
                        });

                    let to_ident = rc
                        .column_name()
                        .and_then(|n| n.ident_token())
                        .map(|nr| Self::identifier_from_token(nr.text()))
                        .or_else(|| {
                            rc.syntax()
                                .descendants()
                                .find_map(PathSegment::cast)
                                .map(|n| Self::identifier_from_name(n.text(), n.is_quoted()))
                        })
                        .or_else(|| {
                            rc.column_name().and_then(|cn| {
                                cn.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| t.kind() != SyntaxKind::WHITESPACE)
                                    .map(|t| Self::identifier_from_token(t.text()))
                            })
                        });

                    if let (Some(from), Some(to)) = (from_ident, to_ident) {
                        actions.push(AlterTableActionFact::RenameColumn { from, to });
                    }
                }
                AlterTableAction::TableRenameTo(rt) => {
                    if let Some(new_name) = rt
                        .table_name()
                        .and_then(|t| t.path())
                        .and_then(|p| Self::path_to_qualified_name(&p))
                    {
                        actions.push(AlterTableActionFact::RenameTo {
                            new_name: new_name.name,
                        });
                    }
                }
                AlterTableAction::AddConstraint(ac) => {
                    if let Some(fact) = Self::extract_add_constraint_fact(&ac) {
                        actions.push(fact);
                    } else {
                        // A typed but unmodeled constraint kind must not be
                        // mistaken for an exact no-op.
                        unsupported_action = true;
                    }
                }
                AlterTableAction::DropConstraint(dc) => {
                    if let Some(name) = dc
                        .constraint_name_ref()
                        .and_then(|nr| nr.path_ref())
                        .and_then(|pr| Self::path_ref_to_qualified_name(&pr))
                        .map(|qn| qn.name.resolve())
                    {
                        actions.push(AlterTableActionFact::DropConstraint {
                            name,
                            if_exists: dc.if_exists().is_some(),
                            cascade: Self::is_cascade(dc.drop_behavior()),
                        });
                    }
                }
                AlterTableAction::AlterColumn(alter_col) => {
                    let col_ident = alter_col
                        .column_name_ref()
                        .and_then(|c| c.ident_token())
                        .map(|t| Self::resolve_identifier_token(t.text()))
                        .or_else(|| {
                            alter_col
                                .syntax()
                                .descendants()
                                .find_map(PathSegment::cast)
                                .map(Self::resolve_name)
                        })
                        .or_else(|| {
                            alter_col.column_name_ref().and_then(|cnr| {
                                cnr.syntax()
                                    .descendants_with_tokens()
                                    .filter_map(|e| e.into_token())
                                    .find(|t| !t.kind().is_trivia())
                                    .map(|t| Self::resolve_identifier_token(t.text()))
                            })
                        });

                    if let (Some(col_name), Some(opt)) = (col_ident, alter_col.option()) {
                        if let Some(fact) = Self::extract_alter_column_option(col_name, opt) {
                            actions.push(fact);
                        } else {
                            // A typed but unmodeled column option must not be
                            // mistaken for an exact no-op.
                            unsupported_action = true;
                        }
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::ValidateConstraint(vc) => {
                    if let Some(constraint_name) = vc
                        .constraint_name_ref()
                        .and_then(|name| name.path_ref())
                        .and_then(|path| Self::path_ref_to_qualified_name(&path))
                        .map(|name| name.name.resolve())
                    {
                        actions.push(AlterTableActionFact::ValidateConstraint { constraint_name });
                    }
                }
                AlterTableAction::SetAccessMethod(sam) => {
                    let access_method = sam
                        .access_method_ref()
                        .and_then(|method| method.ident_token())
                        .map(|token| Self::resolve_identifier_token(token.text()));
                    actions.push(AlterTableActionFact::SetAccessMethod { access_method });
                }
                AlterTableAction::DisableTrigger(dt) => {
                    let trigger_name = match dt.trigger_target() {
                        Some(ast::TriggerTarget::TriggerRef(trigger)) => trigger
                            .ident_token()
                            .map(|name| Self::resolve_identifier_token(name.text())),
                        Some(ast::TriggerTarget::All(_)) => Some("ALL".to_string()),
                        // Constraint triggers are modeled as constraints, not
                        // entries in the user-trigger catalog. Preserve USER
                        // so state can target every tracked user trigger.
                        Some(ast::TriggerTarget::User(_)) => Some("USER".to_string()),
                        None => {
                            unsupported_action = true;
                            continue;
                        }
                    };
                    actions.push(AlterTableActionFact::DisableTrigger { trigger_name });
                }
                AlterTableAction::EnableTrigger(et) => {
                    let trigger_name = match et.trigger_target() {
                        Some(ast::TriggerTarget::TriggerRef(trigger)) => trigger
                            .ident_token()
                            .map(|name| Self::resolve_identifier_token(name.text())),
                        Some(ast::TriggerTarget::All(_)) => Some("ALL".to_string()),
                        Some(ast::TriggerTarget::User(_)) => Some("USER".to_string()),
                        None => {
                            unsupported_action = true;
                            continue;
                        }
                    };
                    actions.push(AlterTableActionFact::EnableTrigger { trigger_name });
                }
                AlterTableAction::SetSchema(ss) => match ss.schema_ref() {
                    Some(schema_ref) => actions.push(AlterTableActionFact::SetSchema {
                        new_schema: Self::resolve_schema_ref(&schema_ref),
                    }),
                    None => unsupported_action = true,
                },
                AlterTableAction::SetTablespace(st) => {
                    match st.tablespace_ref().and_then(|tr| tr.ident_token()) {
                        Some(token) => {
                            let tablespace = Self::resolve_identifier_token(token.text());
                            actions.push(AlterTableActionFact::SetTablespace { tablespace });
                        }
                        None => unsupported_action = true,
                    }
                }
                AlterTableAction::OwnerTo(ot) => match ot.role_ref() {
                    Some(role) => {
                        actions.push(AlterTableActionFact::OwnerTo {
                            new_owner: Self::extract_role(&role),
                        });
                    }
                    None => unsupported_action = true,
                },
                AlterTableAction::SetLogged(_) => {
                    actions.push(AlterTableActionFact::SetLogged);
                }
                AlterTableAction::SetUnlogged(_) => {
                    actions.push(AlterTableActionFact::SetUnlogged);
                }
                AlterTableAction::ReplicaIdentity(ri) => {
                    let option = match ri.replica_identity_option() {
                        Some(ast::ReplicaIdentityOption::ReplicaIdentityDefault(_)) => {
                            ReplicaIdentityFact::Default
                        }
                        Some(ast::ReplicaIdentityOption::ReplicaIdentityFull(_)) => {
                            ReplicaIdentityFact::Full
                        }
                        Some(ast::ReplicaIdentityOption::ReplicaIdentityNothing(_)) => {
                            ReplicaIdentityFact::Nothing
                        }
                        Some(ast::ReplicaIdentityOption::UsingIndexName(using_index)) => {
                            using_index
                                .index_ref()
                                .and_then(|index| index.path_ref())
                                .and_then(|path| Self::path_ref_to_qualified_name(&path))
                                .map(ReplicaIdentityFact::UsingIndex)
                                .unwrap_or_else(|| {
                                    unsupported_action = true;
                                    ReplicaIdentityFact::Default
                                })
                        }
                        None => {
                            unsupported_action = true;
                            ReplicaIdentityFact::Default
                        }
                    };
                    actions.push(AlterTableActionFact::ReplicaIdentity { option });
                }
                AlterTableAction::ClusterOn(co) => {
                    let index = co
                        .index_ref()
                        .and_then(|ir| ir.path_ref())
                        .and_then(|pr| Self::path_ref_to_qualified_name(&pr));
                    if let Some(index) = index {
                        actions.push(AlterTableActionFact::ClusterOn { index });
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::SetWithoutCluster(_) => {
                    actions.push(AlterTableActionFact::SetWithoutCluster);
                }
                AlterTableAction::SetOptions(options) => {
                    if let Some(attributes) =
                        Self::extract_attribute_options(options.attribute_list())
                    {
                        actions.push(AlterTableActionFact::SetTableOptions { attributes });
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::ResetOptions(options) => {
                    if let Some(attributes) =
                        Self::extract_attribute_options_raw(options.attribute_list())
                    {
                        actions.push(AlterTableActionFact::ResetTableOptions { attributes });
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::InheritTable(it) => {
                    if let Some(path) = it.table_name_ref().and_then(|t| t.path_ref())
                        && let Some(parent) = Self::path_ref_to_qualified_name(&path)
                    {
                        actions.push(AlterTableActionFact::InheritTable { parent });
                    }
                }
                AlterTableAction::NoInheritTable(nit) => {
                    if let Some(path) = nit.table_name_ref().and_then(|t| t.path_ref())
                        && let Some(parent) = Self::path_ref_to_qualified_name(&path)
                    {
                        actions.push(AlterTableActionFact::NoInheritTable { parent });
                    }
                }
                AlterTableAction::OfType(of_type) => {
                    let type_name = of_type
                        .type_name_ref()
                        .and_then(|name| name.path_ref())
                        .and_then(|path| Self::path_ref_to_qualified_name(&path));
                    if let Some(type_name) = type_name {
                        actions.push(AlterTableActionFact::OfType { type_name });
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::NotOf(_) => actions.push(AlterTableActionFact::NotOf),
                AlterTableAction::MergePartitions(mp) => {
                    let sources: Vec<QualifiedName> = mp
                        .table_name_ref_list()
                        .map(|list| {
                            list.table_name_refs()
                                .filter_map(|t| {
                                    t.path_ref()
                                        .and_then(|p| Self::path_ref_to_qualified_name(&p))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(target) = mp
                        .table_name()
                        .and_then(|t| t.path())
                        .and_then(|p| Self::path_to_qualified_name(&p))
                    {
                        actions.push(AlterTableActionFact::MergePartitions { sources, target });
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::SplitPartition(sp) => {
                    let source = sp
                        .table_name_ref()
                        .and_then(|t| t.path_ref())
                        .and_then(|p| Self::path_ref_to_qualified_name(&p));
                    let targets: Vec<crate::_internal::analysis::facts::SplitPartitionTargetFact> = sp
                        .partition_list()
                        .map(|list| {
                            list.partitions()
                                .filter_map(|part| {
                                    let name = part
                                        .table_name_ref()
                                        .and_then(|t| t.path_ref())
                                        .and_then(|p| Self::path_ref_to_qualified_name(&p))?;
                                    let bound = part
                                        .partition_type()
                                        .map(|pt| pt.syntax().text().to_string().trim().to_string())?;
                                    Some(crate::_internal::analysis::facts::SplitPartitionTargetFact {
                                        name,
                                        bound,
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(source) = source {
                        actions.push(AlterTableActionFact::SplitPartition { source, targets });
                    } else {
                        unsupported_action = true;
                    }
                }
                AlterTableAction::ForceRls(_) => {
                    actions.push(AlterTableActionFact::ForceRls);
                }
                AlterTableAction::NoForceRls(_) => {
                    actions.push(AlterTableActionFact::NoForceRls);
                }
                AlterTableAction::EnableRls(_) => {
                    actions.push(AlterTableActionFact::EnableRls);
                }
                AlterTableAction::DisableRls(_) => {
                    actions.push(AlterTableActionFact::DisableRls);
                }
                AlterTableAction::EnableRule(rule) => {
                    actions.push(AlterTableActionFact::SetRuleMode {
                        rule_name: rule
                            .rule_ref()
                            .and_then(|rule| rule.ident_token())
                            .map(|token| Self::resolve_identifier_token(token.text())),
                        mode: crate::_internal::analysis::facts::RuleEnableModeFact::Origin,
                    });
                }
                AlterTableAction::DisableRule(rule) => {
                    actions.push(AlterTableActionFact::SetRuleMode {
                        rule_name: rule
                            .rule_ref()
                            .and_then(|rule| rule.ident_token())
                            .map(|token| Self::resolve_identifier_token(token.text())),
                        mode: crate::_internal::analysis::facts::RuleEnableModeFact::Disabled,
                    });
                }
                AlterTableAction::EnableReplicaRule(rule) => {
                    actions.push(AlterTableActionFact::SetRuleMode {
                        rule_name: rule
                            .rule_ref()
                            .and_then(|rule| rule.ident_token())
                            .map(|token| Self::resolve_identifier_token(token.text())),
                        mode: crate::_internal::analysis::facts::RuleEnableModeFact::Replica,
                    });
                }
                AlterTableAction::EnableAlwaysRule(rule) => {
                    actions.push(AlterTableActionFact::SetRuleMode {
                        rule_name: rule
                            .rule_ref()
                            .and_then(|rule| rule.ident_token())
                            .map(|token| Self::resolve_identifier_token(token.text())),
                        mode: crate::_internal::analysis::facts::RuleEnableModeFact::Always,
                    });
                }
                AlterTableAction::EnableAlwaysTrigger(eat) => {
                    let trigger_name = eat
                        .trigger_ref()
                        .and_then(|tr| tr.ident_token())
                        .map(|n| Self::resolve_identifier_token(n.text()))
                        .or_else(|| {
                            eat.syntax()
                                .descendants()
                                .find_map(NameRef::cast)
                                .map(|nr| Self::resolve_name_ref(&nr))
                        });
                    actions.push(AlterTableActionFact::EnableAlwaysTrigger { trigger_name });
                }
                AlterTableAction::EnableReplicaTrigger(ert) => {
                    let trigger_name = ert
                        .trigger_ref()
                        .and_then(|tr| tr.ident_token())
                        .map(|n| Self::resolve_identifier_token(n.text()))
                        .or_else(|| {
                            ert.syntax()
                                .descendants()
                                .find_map(NameRef::cast)
                                .map(|nr| Self::resolve_name_ref(&nr))
                        });
                    actions.push(AlterTableActionFact::EnableReplicaTrigger { trigger_name });
                }
                _ => {
                    // Parser-accepted actions that are not represented in our
                    // fact model must take the engine's explicit opaque path
                    // instead of becoming an exact no-op.
                    unsupported_action = true;
                }
            }
        }

        Some((actions, unsupported_action))
    }

    /// Extracts a single `ALTER COLUMN` subcommand (`SET DATA TYPE`, `SET/DROP DEFAULT`,
    /// `SET/DROP NOT NULL`, `ADD GENERATED`, `SET/DROP EXPRESSION`, `SET STORAGE`, `SET COMPRESSION`,
    /// `SET STATISTICS`, or `SET/RESET` attribute options).
    pub(super) fn extract_alter_column_option(
        col_name: String,
        opt: AlterColumnOption,
    ) -> Option<AlterTableActionFact> {
        match opt {
            AlterColumnOption::SetStorage(storage) => Some(AlterTableActionFact::SetStorage {
                column: col_name,
                mode: storage
                    .storage_mode()?
                    .syntax()
                    .text()
                    .to_string()
                    .to_ascii_uppercase(),
            }),
            AlterColumnOption::SetCompression(compression) => {
                let method = compression.compression_method_name()?;
                Some(AlterTableActionFact::SetCompression {
                    column: col_name,
                    method: method
                        .ident_token()
                        .map(|token| Self::resolve_identifier_token(token.text())),
                })
            }
            AlterColumnOption::SetStatistics(statistics) => {
                let target = if statistics.default_token().is_some() {
                    None
                } else {
                    Some(
                        statistics
                            .expr()?
                            .syntax()
                            .text()
                            .to_string()
                            .parse::<i32>()
                            .ok()?,
                    )
                };
                Some(AlterTableActionFact::SetStatistics {
                    column: col_name,
                    target,
                })
            }
            AlterColumnOption::DropExpression(drop_expression) => {
                Some(AlterTableActionFact::DropExpression {
                    column: col_name,
                    if_exists: drop_expression.if_exists().is_some(),
                })
            }
            AlterColumnOption::SetNotNull(_) => {
                Some(AlterTableActionFact::SetNotNull { column: col_name })
            }
            AlterColumnOption::DropNotNull(_) => {
                Some(AlterTableActionFact::DropNotNull { column: col_name })
            }
            AlterColumnOption::SetType(st) => {
                let target_ty = st.ty()?.syntax().text().to_string();
                let has_using = st.using_expr().is_some();
                let using_is_identity_cast =
                    st.using_expr().and_then(|u| u.expr()).is_some_and(|expr| {
                        // Unwrap only balanced outer ParenExpr nodes via the AST so `CAST(col AS ty)`,
                        // `(col)::ty`, and type modifiers like `varchar(20)` stay intact, and compare
                        // resolved identifiers exactly (preserving quoted case like `"Payload"`).
                        fn strip_parens(mut e: ast::Expr) -> Option<ast::Expr> {
                            loop {
                                match e {
                                    ast::Expr::ParenExpr(p) => e = p.expr()?,
                                    other => return Some(other),
                                }
                            }
                        }
                        let matches_col = |e: ast::Expr| {
                            matches!(
                                strip_parens(e),
                                Some(ast::Expr::NameRef(nr)) if Self::resolve_name_ref(&nr) == col_name
                            )
                        };
                        // Normalize whitespace and fold unquoted identifiers/keywords to
                        // lowercase while preserving exact case inside double-quoted identifiers
                        // (e.g. `public."D"` vs `public."d"`).
                        let norm_ty = |t: &str| {
                            let mut out = String::with_capacity(t.len());
                            let mut in_quote = false;
                            let mut prev_space = false;
                            let mut chars = t.trim().chars().peekable();
                            while let Some(ch) = chars.next() {
                                if ch == '"' {
                                    out.push('"');
                                    if in_quote && chars.peek() == Some(&'"') {
                                        if let Some(next_ch) = chars.next() {
                                            out.push(next_ch);
                                        }
                                    } else {
                                        in_quote = !in_quote;
                                    }
                                    prev_space = false;
                                } else if in_quote {
                                    out.push(ch);
                                } else if ch.is_whitespace() {
                                    if !prev_space {
                                        out.push(' ');
                                        prev_space = true;
                                    }
                                } else {
                                    out.push(ch.to_ascii_lowercase());
                                    prev_space = false;
                                }
                            }
                            out
                        };
                        let target_norm = norm_ty(&target_ty);
                        let Some(unwrapped) = strip_parens(expr) else {
                            return false;
                        };
                        if matches_col(unwrapped.clone()) {
                            return true;
                        }
                        if let ast::Expr::CastExpr(cast) = unwrapped {
                            return cast.expr().is_some_and(matches_col)
                                && cast
                                    .ty()
                                    .is_some_and(|t| norm_ty(&t.syntax().text().to_string()) == target_norm);
                        }
                        false
                    });
                let has_collation = st.syntax().children_with_tokens().any(|el| {
                    if let Some(tok) = el.as_token() {
                        tok.kind() == squawk_syntax::SyntaxKind::COLLATE_KW
                    } else if let Some(node) = el.as_node() {
                        !ast::UsingExpr::can_cast(node.kind())
                            && (ast::Collate::can_cast(node.kind())
                                || node
                                    .descendants_with_tokens()
                                    .any(|d| d.kind() == squawk_syntax::SyntaxKind::COLLATE_KW))
                    } else {
                        false
                    }
                });
                Some(AlterTableActionFact::SetType {
                    column: col_name,
                    ty: target_ty,
                    has_using,
                    using_is_identity_cast,
                    has_collation,
                })
            }
            AlterColumnOption::SetDefault(sd) => Some(AlterTableActionFact::SetDefault {
                column: col_name,
                default: sd
                    .expr()
                    .map(crate::_internal::analysis::expr_visitor::ExprVisitor::convert),
            }),
            AlterColumnOption::DropDefault(_) => Some(AlterTableActionFact::SetDefault {
                column: col_name,
                default: None,
            }),
            AlterColumnOption::AddGenerated(add) => {
                let generation = match add.generated_when()? {
                    ast::GeneratedWhen::GeneratedAlways(_) => {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                    }
                    ast::GeneratedWhen::GeneratedByDefault(_) => {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
                    }
                };
                let identity_sequence = match add.sequence_option_list() {
                    Some(options) => Self::extract_sequence_options(options.sequence_options())?,
                    None => Default::default(),
                };
                Some(AlterTableActionFact::AddIdentity {
                    column: col_name,
                    generation,
                    identity_sequence: Box::new(identity_sequence),
                })
            }
            AlterColumnOption::DropIdentity(drop_identity) => {
                Some(AlterTableActionFact::DropIdentity {
                    column: col_name,
                    if_exists: drop_identity.if_exists().is_some(),
                })
            }
            AlterColumnOption::SetGenerated(set_generated) => {
                let generation = match set_generated.generated_when()? {
                    ast::GeneratedWhen::GeneratedAlways(_) => {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                    }
                    ast::GeneratedWhen::GeneratedByDefault(_) => {
                        crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
                    }
                };
                Some(AlterTableActionFact::SetIdentityGeneration {
                    column: col_name,
                    generation: Some(generation),
                    sequence_options: Vec::new(),
                })
            }
            AlterColumnOption::SetGeneratedOptions(opts) => {
                let mut generation = None;
                let mut sequence_options = Vec::new();
                for item in opts.set_generated_options() {
                    match item {
                        ast::SetGeneratedOption::SetGenerated(set_generated) => {
                            generation = Some(match set_generated.generated_when()? {
                                ast::GeneratedWhen::GeneratedAlways(_) => {
                                    crate::_internal::analysis::facts::ColumnGeneration::IdentityAlways
                                }
                                ast::GeneratedWhen::GeneratedByDefault(_) => {
                                    crate::_internal::analysis::facts::ColumnGeneration::IdentityByDefault
                                }
                            });
                        }
                        ast::SetGeneratedOption::Restart(restart) => {
                            let val = match restart.expr() {
                                Some(expr) => Some(Self::resolve_i64_expr(&expr)?),
                                None => None,
                            };
                            sequence_options.push(
                                crate::_internal::analysis::facts::SequenceOptionFact::Restart(val),
                            );
                        }
                        ast::SetGeneratedOption::SetSequenceOption(seq_opt) => {
                            if let Some(opt) = seq_opt
                                .sequence_option()
                                .and_then(Self::extract_alter_sequence_option)
                            {
                                sequence_options.push(opt);
                            }
                        }
                    }
                }
                Some(AlterTableActionFact::SetIdentityGeneration {
                    column: col_name,
                    generation,
                    sequence_options,
                })
            }
            AlterColumnOption::Restart(restart) => {
                let val = match restart.expr() {
                    Some(expr) => Some(Self::resolve_i64_expr(&expr)?),
                    None => None,
                };
                Some(AlterTableActionFact::SetIdentityGeneration {
                    column: col_name,
                    generation: None,
                    sequence_options: vec![
                        crate::_internal::analysis::facts::SequenceOptionFact::Restart(val),
                    ],
                })
            }
            AlterColumnOption::SetSequenceOption(seq_opt) => {
                let opt = seq_opt
                    .sequence_option()
                    .and_then(Self::extract_alter_sequence_option)?;
                Some(AlterTableActionFact::SetIdentityGeneration {
                    column: col_name,
                    generation: None,
                    sequence_options: vec![opt],
                })
            }
            AlterColumnOption::SetExpression(se) => Some(AlterTableActionFact::SetExpression {
                column: col_name,
                expression_sql: se.expr()?.syntax().text().to_string(),
                expr: se
                    .expr()
                    .map(crate::_internal::analysis::expr_visitor::ExprVisitor::convert)
                    .unwrap_or(ExprIr::Omitted),
            }),
            AlterColumnOption::SetOptions(options) => Some(AlterTableActionFact::SetOptions {
                column: col_name,
                attributes: Self::extract_attribute_options(options.attribute_list())?,
            }),
            AlterColumnOption::ResetOptions(options) => Some(AlterTableActionFact::ResetOptions {
                column: col_name,
                attributes: Self::extract_attribute_options_raw(options.attribute_list())?,
            }),
            AlterColumnOption::Inherit(i) => Some(AlterTableActionFact::Inherit {
                column: col_name,
                parent: i
                    .syntax()
                    .descendants()
                    .find_map(Path::cast)
                    .and_then(|p| Self::path_to_qualified_name(&p))
                    .unwrap_or_else(|| {
                        QualifiedName::new(None, Ident::new("unknown".to_string(), false))
                    }),
            }),
            AlterColumnOption::NoInherit(ni) => Some(AlterTableActionFact::NoInherit {
                column: col_name,
                parent: ni
                    .syntax()
                    .descendants()
                    .find_map(Path::cast)
                    .and_then(|p| Self::path_to_qualified_name(&p))
                    .unwrap_or_else(|| {
                        QualifiedName::new(None, Ident::new("unknown".to_string(), false))
                    }),
            }),
            _ => None,
        }
    }

    /// The option's namespace, normalized the way PostgreSQL folds an
    /// unquoted identifier. `None` when the SQL gave a bare name.
    pub(super) fn attribute_namespace(option: &ast::AttributeOption) -> Option<String> {
        option.namespace().map(|namespace| {
            Self::resolve_identifier_token(namespace.syntax().text().to_string().trim())
        })
    }

    /// The options of a `SET (...)` list. A name written without a value means
    /// `true`, as the server's `transformRelOptions` reads it.
    pub(super) fn extract_attribute_options(
        list: Option<ast::AttributeList>,
    ) -> Option<Vec<crate::_internal::analysis::facts::AttributeFact>> {
        let mut attributes = Self::extract_attribute_options_raw(list)?;
        for attribute in &mut attributes {
            if attribute.value.is_none() {
                attribute.value = Some("true".to_string());
            }
        }
        Some(attributes)
    }

    /// The options of a `SET`/`RESET` list with the value exactly as written. A
    /// missing value stays `None`, which is how a `RESET` tells that PostgreSQL
    /// would refuse the value it carries.
    pub(super) fn extract_attribute_options_raw(
        list: Option<ast::AttributeList>,
    ) -> Option<Vec<crate::_internal::analysis::facts::AttributeFact>> {
        let attributes = list?
            .attribute_options()
            .map(|option| {
                Some(crate::_internal::analysis::facts::AttributeFact {
                    name: Self::resolve_identifier_token(
                        option.name()?.syntax().text().to_string().trim(),
                    ),
                    // A string literal is read as the value it spells, so an
                    // explicitly empty one is the empty string, not its quotes.
                    value: option.attribute_value().map(|value| {
                        value
                            .literal()
                            .and_then(|literal| Self::resolve_string_literal(&literal))
                            .unwrap_or_else(|| value.syntax().text().to_string().trim().to_string())
                    }),
                    namespace: Self::attribute_namespace(&option),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        (!attributes.is_empty()).then_some(attributes)
    }

    /// Extract one ADD CONSTRAINT action, preserving NOT VALID.
    pub(super) fn extract_add_constraint_fact(
        ac: &squawk_syntax::ast::AddConstraint,
    ) -> Option<AlterTableActionFact> {
        let constraint = ac.constraint()?;
        match constraint {
            ast::Constraint::ForeignKeyConstraint(fkc) => {
                let not_valid = fkc
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NotValid(_)));
                let not_enforced = fkc
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NotEnforced(_)));
                let has_enforced_clause = not_enforced
                    || fkc
                        .constraint_options()
                        .any(|option| matches!(option, ast::ConstraintOption::Enforced(_)));
                let constraint_name = fkc
                    .constraint_name_clause()
                    .and_then(|cn| cn.constraint_name())
                    .and_then(|cn| cn.ident_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                    .or_else(|| {
                        fkc.syntax()
                            .descendants()
                            .find_map(ast::ConstraintName::cast)
                            .and_then(|cn| cn.ident_token())
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    });
                let path = fkc.table_name_ref()?.path_ref()?;
                let references = Self::path_ref_to_qualified_name(&path)?;
                let column_lists = Self::extract_foreign_key_column_lists(&fkc);
                let on_delete_cascade = fkc.referential_actions().any(|a| {
                    matches!(
                        a,
                        ast::ReferentialAction::OnDeleteAction(od)
                            if matches!(od.ref_action(), Some(ast::RefAction::Cascade(_)))
                    )
                });
                let on_update_cascade = fkc.referential_actions().any(|a| {
                    matches!(
                        a,
                        ast::ReferentialAction::OnUpdateAction(ou)
                            if matches!(ou.ref_action(), Some(ast::RefAction::Cascade(_)))
                    )
                });
                let has_explicit_on_delete = fkc
                    .referential_actions()
                    .any(|a| matches!(a, ast::ReferentialAction::OnDeleteAction(_)));
                let on_delete_restrict = fkc.referential_actions().any(|a| {
                    matches!(
                        a,
                        ast::ReferentialAction::OnDeleteAction(od)
                            if matches!(od.ref_action(), Some(ast::RefAction::Restrict(_)))
                    )
                });
                let on_update_restrict = fkc.referential_actions().any(|a| {
                    matches!(
                        a,
                        ast::ReferentialAction::OnUpdateAction(ou)
                            if matches!(ou.ref_action(), Some(ast::RefAction::Restrict(_)))
                    )
                });
                let is_deferrable = fkc.constraint_options().any(|option| {
                    matches!(
                        option,
                        ast::ConstraintOption::DeferrableConstraintOption(_)
                            | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                    )
                });
                let unsupported_period_action = Self::foreign_key_unsupported_period_action(&fkc);
                Some(AlterTableActionFact::AddForeignKey {
                    constraint_name,
                    references,
                    from_columns: column_lists.first().cloned().unwrap_or_default(),
                    to_columns: column_lists.get(1).cloned().unwrap_or_default(),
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
                })
            }
            ast::Constraint::CheckConstraint(cc) => {
                let not_valid = cc
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NotValid(_)));
                let not_enforced = cc
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NotEnforced(_)));
                let has_enforced_clause = not_enforced
                    || cc
                        .constraint_options()
                        .any(|option| matches!(option, ast::ConstraintOption::Enforced(_)));
                let has_subquery = cc.expr().is_some_and(|e| {
                    e.syntax()
                        .descendants()
                        .any(|n| n.kind() == SyntaxKind::SELECT)
                });
                let is_deferrable = cc.constraint_options().any(|option| {
                    matches!(
                        option,
                        ast::ConstraintOption::DeferrableConstraintOption(_)
                            | ast::ConstraintOption::NotDeferrableConstraintOption(_)
                            | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                            | ast::ConstraintOption::InitiallyImmediateConstraintOption(_)
                    )
                });
                let constraint_name = cc
                    .constraint_name_clause()
                    .and_then(|cn| cn.constraint_name())
                    .and_then(|cn| cn.ident_token())
                    .map(|t| Self::resolve_identifier_token(t.text()))
                    .or_else(|| {
                        cc.syntax()
                            .descendants()
                            .find_map(ast::ConstraintName::cast)
                            .and_then(|cn| cn.ident_token())
                            .map(|t| Self::resolve_identifier_token(t.text()))
                    });
                let expr = cc
                    .expr()
                    .map(crate::_internal::analysis::expr_visitor::ExprVisitor::convert);
                let (columns, columns_complete) = expr
                    .clone()
                    .map(Self::expr_columns_with_completeness)
                    .unwrap_or((Vec::new(), false));
                Some(AlterTableActionFact::AddCheckConstraint {
                    constraint_name,
                    definition: cc.expr()?.syntax().text().to_string(),
                    expr,
                    columns,
                    columns_complete,
                    not_valid,
                    not_enforced,
                    has_enforced_clause,
                    has_subquery,
                    is_deferrable,
                    no_inherit: cc
                        .constraint_options()
                        .any(|option| matches!(option, ast::ConstraintOption::NoInherit(_))),
                })
            }
            ast::Constraint::UniqueConstraint(unique) => {
                let constraint_name = unique
                    .constraint_name_clause()
                    .and_then(|clause| clause.constraint_name())
                    .and_then(|name| name.ident_token())
                    .map(|token| Self::resolve_identifier_token(token.text()));
                let using_index = unique
                    .using_index()
                    .and_then(|using_index| using_index.index_ref())
                    .and_then(|index_ref| index_ref.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path));
                let columns = unique
                    .index_parameters()
                    .and_then(|params| params.column_list())
                    .map(Self::extract_constraint_column_list_names)
                    .unwrap_or_default();
                let nulls_not_distinct = unique
                    .syntax()
                    .descendants()
                    .any(|n| ast::NullsNotDistinct::cast(n).is_some());
                let without_overlaps = unique
                    .syntax()
                    .descendants()
                    .any(|n| n.kind() == SyntaxKind::WITHOUT_OVERLAPS);
                let is_deferrable = unique.constraint_options().any(|option| {
                    matches!(
                        option,
                        ast::ConstraintOption::DeferrableConstraintOption(_)
                            | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                    )
                });
                Some(AlterTableActionFact::AddUniqueConstraint {
                    constraint_name,
                    columns,
                    using_index,
                    nulls_not_distinct,
                    without_overlaps,
                    is_deferrable,
                })
            }
            ast::Constraint::PrimaryKeyConstraint(primary_key) => {
                let constraint_name = primary_key
                    .constraint_name_clause()
                    .and_then(|clause| clause.constraint_name())
                    .and_then(|name| name.ident_token())
                    .map(|token| Self::resolve_identifier_token(token.text()));
                let using_index = primary_key
                    .using_index()
                    .and_then(|using_index| using_index.index_ref())
                    .and_then(|index_ref| index_ref.path_ref())
                    .and_then(|path| Self::path_ref_to_qualified_name(&path));
                let columns = primary_key
                    .index_parameters()
                    .and_then(|params| params.column_list())
                    .map(Self::extract_constraint_column_list_names)
                    .unwrap_or_default();
                let without_overlaps = primary_key
                    .syntax()
                    .descendants()
                    .any(|n| n.kind() == SyntaxKind::WITHOUT_OVERLAPS);
                let is_deferrable = primary_key.constraint_options().any(|option| {
                    matches!(
                        option,
                        ast::ConstraintOption::DeferrableConstraintOption(_)
                            | ast::ConstraintOption::InitiallyDeferredConstraintOption(_)
                    )
                });
                Some(AlterTableActionFact::AddPrimaryKeyConstraint {
                    constraint_name,
                    columns,
                    using_index,
                    without_overlaps,
                    is_deferrable,
                })
            }
            ast::Constraint::NotNullConstraint(nn) => {
                let column = nn
                    .column_name_ref()?
                    .syntax()
                    .first_token()
                    .map(|t| Self::resolve_identifier_token(t.text()))?;
                let constraint_name = nn
                    .constraint_name_clause()
                    .and_then(|cn| cn.constraint_name())
                    .and_then(|cn| cn.ident_token())
                    .map(|t| Self::resolve_identifier_token(t.text()));
                let not_valid = nn
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NotValid(_)));
                let no_inherit = nn
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NoInherit(_)));
                Some(AlterTableActionFact::AddNotNullConstraint {
                    constraint_name,
                    column,
                    not_valid,
                    no_inherit,
                })
            }
            ast::Constraint::ExcludeConstraint(exclusion) => {
                let constraint_name = exclusion
                    .constraint_name_clause()
                    .and_then(|clause| clause.constraint_name())
                    .and_then(|name| name.ident_token())
                    .map(|token| Self::resolve_identifier_token(token.text()));
                let mut columns_complete = true;
                let columns: Vec<String> = exclusion
                    .constraint_exclusion_list()
                    .map(|list| {
                        list.constraint_exclusions()
                            .filter_map(|item| item.partition_item()?.expr())
                            .map(crate::_internal::analysis::expr_visitor::ExprVisitor::convert)
                            .map(Self::expr_columns_with_completeness)
                            .inspect(|(_, complete)| columns_complete &= *complete)
                            .flat_map(|(columns, _)| columns)
                            .collect()
                    })
                    .unwrap_or_else(|| {
                        columns_complete = false;
                        Vec::new()
                    });
                let mut referenced_columns = Vec::new();
                if let Some(where_clause) = exclusion.where_condition_clause() {
                    if let Some(expr) = where_clause.expr() {
                        let (where_cols, complete) = Self::expr_columns_with_completeness(
                            crate::_internal::analysis::expr_visitor::ExprVisitor::convert(expr),
                        );
                        columns_complete &= complete;
                        for col in where_cols {
                            if !columns.contains(&col) && !referenced_columns.contains(&col) {
                                referenced_columns.push(col);
                            }
                        }
                    } else {
                        columns_complete = false;
                    }
                }
                if let Some(inc) = exclusion.constraint_include_clause() {
                    for col_name in Self::extract_column_ref_list(inc.column_ref_list()) {
                        if !columns.contains(&col_name) && !referenced_columns.contains(&col_name) {
                            referenced_columns.push(col_name);
                        }
                    }
                }
                let using_method = exclusion
                    .syntax()
                    .children()
                    .find_map(ast::UsingMethod::cast)
                    .and_then(|um| um.access_method_ref())
                    .and_then(|nr| nr.ident_token())
                    .map(|t| Self::resolve_identifier_token(t.text()));
                let not_enforced = exclusion
                    .constraint_options()
                    .any(|option| matches!(option, ast::ConstraintOption::NotEnforced(_)));
                Some(AlterTableActionFact::AddExcludeConstraint {
                    constraint_name,
                    using_method,
                    columns,
                    referenced_columns,
                    columns_complete,
                    not_enforced,
                })
            }
            _ => None,
        }
    }
}
