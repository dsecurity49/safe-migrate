//! AST extraction for schema DDL (`CREATE/ALTER/DROP SCHEMA`).

use super::*;

impl AstVisitor {
    /// Extracts a `CREATE SCHEMA` statement, including `CREATE SCHEMA AUTHORIZATION <role>`
    /// where the schema name is implicitly taken from the role name.
    pub(super) fn extract_create_schema(node: &ast::CreateSchema) -> Option<StatementFact> {
        let (name, authorization) = match node.create_schema_target()? {
            ast::CreateSchemaTarget::NamedSchema(ns) => (
                ns.schema()
                    .and_then(|schema| schema.syntax().first_token())
                    .map(|token| Self::identifier_from_token(token.text()))?,
                ns.role_ref().map(|role| Self::extract_role(&role)),
            ),
            ast::CreateSchemaTarget::AuthorizationSchema(aus) => {
                let role = aus.role()?;
                let authorization = Self::extract_role_node(&role);
                let crate::_internal::analysis::facts::RoleFact::Named { name, .. } =
                    &authorization
                else {
                    return None;
                };
                (Ident::new(name.clone(), true), Some(authorization))
            }
        };

        Some(StatementFact::CreateSchema {
            name: QualifiedName::new(None, name),
            if_not_exists: node.if_not_exists().is_some(),
            authorization,
        })
    }

    /// Extracts an `ALTER SCHEMA` statement (`RENAME TO` or `OWNER TO`).
    pub(super) fn extract_alter_schema(node: &ast::AlterSchema) -> Option<StatementFact> {
        let nr = node.schema_ref()?.syntax().first_token()?;
        let name = QualifiedName::new(None, Self::identifier_from_token(nr.text()));
        let action = node.action().and_then(|a| match a {
            ast::AlterSchemaAction::SchemaRenameTo(rt) => {
                rt.schema().and_then(|s| s.syntax().first_token()).map(|n| {
                    crate::_internal::analysis::facts::AlterSchemaActionFact::RenameTo {
                        new_name: Self::identifier_from_token(n.text()),
                    }
                })
            }
            ast::AlterSchemaAction::OwnerTo(owner) => owner.role_ref().map(|role| {
                crate::_internal::analysis::facts::AlterSchemaActionFact::OwnerTo {
                    new_owner: Self::extract_role(&role),
                }
            }),
        })?;
        Some(StatementFact::AlterSchema { name, action })
    }

    /// Extracts a `DROP SCHEMA` statement.
    pub(super) fn extract_drop_schema(node: &ast::DropSchema) -> Option<StatementFact> {
        // DROP SCHEMA uses NameRef nodes (bare identifiers), NOT Path nodes.
        // Squawk's DropSchema accessor exposes name_refs() for exactly this reason.
        let names: Vec<QualifiedName> = node
            .schema_refs()
            .filter_map(|r| r.syntax().first_token())
            .map(|nr| QualifiedName::new(None, Self::identifier_from_token(nr.text())))
            .collect();

        if names.is_empty() {
            return None;
        }

        Some(StatementFact::DropSchema {
            names,
            if_exists: node.if_exists().is_some(),
            cascade: Self::is_cascade(node.drop_behavior()),
        })
    }
}

impl AstVisitor {
    /// Extracts `CREATE SCHEMA` plus any embedded schema elements (`CREATE TABLE`,
    /// `CREATE VIEW`, `CREATE INDEX`, `CREATE SEQUENCE`, `GRANT`, etc.), ordering
    /// elements in PostgreSQL's `transformCreateSchemaStmtElements` dependency order,
    /// qualifying unqualified object names into the newly created schema, and
    /// rejecting explicit qualifiers targeting a different schema.
    pub(crate) fn extract_create_schema_facts(
        node: &ast::CreateSchema,
    ) -> Result<Vec<StatementFact>, String> {
        let Some(schema_fact) = Self::extract_create_schema(node) else {
            return Ok(Vec::new());
        };
        let schema_ident = match &schema_fact {
            StatementFact::CreateSchema { name, .. } => name.name.clone(),
            _ => return Ok(vec![schema_fact]),
        };
        let mut embedded = Vec::new();
        for elem in node.schema_elements() {
            let Some(mut fact) = Self::extract_schema_element(&elem)? else {
                continue;
            };
            Self::qualify_schema_element_fact(&mut fact, &schema_ident)?;
            embedded.push(fact);
        }
        // PostgreSQL (`parse_utilcmd.c:transformCreateSchemaStmtElements`) creates
        // tables/sequences/types before views/routines, then indexes/triggers, then grants.
        // Defer foreign keys referencing another table created inside the same CREATE SCHEMA
        // so forward and mutual FK references resolve cleanly.
        embedded.sort_by_key(Self::schema_element_order_bucket);
        let schema_table_names: std::collections::HashSet<String> = embedded
            .iter()
            .filter_map(|f| match f {
                StatementFact::CreateTable { name, .. } => Some(name.name.resolve()),
                _ => None,
            })
            .collect();
        let mut deferred_fks = Vec::new();
        let mut seen_tables = std::collections::HashSet::new();
        for fact in &mut embedded {
            if let StatementFact::CreateTable {
                name, foreign_keys, ..
            } = fact
            {
                let table_name = name.name.resolve();
                let table_qname = name.clone();
                let mut kept = Vec::with_capacity(foreign_keys.len());
                for mut fk in std::mem::take(foreign_keys) {
                    let target_name = fk.references.name.resolve();
                    let targets_same_schema_table = schema_table_names.contains(&target_name)
                        && fk
                            .references
                            .schema
                            .as_ref()
                            .is_none_or(|s| s.resolve() == schema_ident.resolve());
                    if targets_same_schema_table && fk.references.schema.is_none() {
                        fk.references.schema = Some(schema_ident.clone());
                    }
                    let is_forward_same_schema = targets_same_schema_table
                        && target_name != table_name
                        && !seen_tables.contains(&target_name);
                    if is_forward_same_schema {
                        deferred_fks.push(StatementFact::AlterTable {
                            name: table_qname.clone(),
                            if_exists: false,
                            only: false,
                            actions: vec![
                                crate::_internal::analysis::facts::AlterTableActionFact::AddForeignKey {
                                    constraint_name: fk.constraint_name,
                                    references: fk.references,
                                    from_columns: fk.from_columns,
                                    to_columns: fk.to_columns,
                                    not_valid: false,
                                    not_enforced: fk.not_enforced,
                                    has_enforced_clause: fk.has_enforced_clause,
                                    on_delete_cascade: fk.on_delete_cascade,
                                    on_update_cascade: fk.on_update_cascade,
                                    has_explicit_on_delete: fk.has_explicit_on_delete,
                                    on_delete_restrict: fk.on_delete_restrict,
                                    on_update_restrict: fk.on_update_restrict,
                                    is_deferrable: fk.is_deferrable,
                                    unsupported_period_action: fk.unsupported_period_action,
                                },
                            ],
                        });
                    } else {
                        kept.push(fk);
                    }
                }
                *foreign_keys = kept;
                seen_tables.insert(table_name);
            }
        }
        let mut facts = Vec::with_capacity(1 + embedded.len() + deferred_fks.len());
        facts.push(schema_fact);
        if deferred_fks.is_empty() {
            facts.extend(embedded);
        } else {
            let split_idx = embedded
                .iter()
                .position(|f| Self::schema_element_order_bucket(f) > 0)
                .unwrap_or(embedded.len());
            facts.extend(embedded.drain(..split_idx));
            facts.extend(deferred_fks);
            facts.extend(embedded);
        }
        Ok(facts)
    }

    fn schema_element_order_bucket(fact: &StatementFact) -> u8 {
        match fact {
            StatementFact::CreateType(_)
            | StatementFact::CreateDomain(_)
            | StatementFact::CreateSequence { .. }
            | StatementFact::CreateTable { .. } => 0,
            StatementFact::CreateView { .. }
            | StatementFact::CreateFunction(_)
            | StatementFact::CreateProcedure(_) => 1,
            StatementFact::CreateIndex { .. } | StatementFact::CreateTrigger { .. } => 2,
            StatementFact::Grant(_) => 3,
            _ => 4,
        }
    }

    /// PostgreSQL's `schema_stmt` grammar only permits `CREATE TABLE`, `CREATE VIEW`,
    /// `CREATE INDEX`, `CREATE SEQUENCE`, `CREATE TRIGGER`, and `GRANT` inside
    /// `CREATE SCHEMA`; any other element accepted by Squawk is rejected as a syntax error.
    fn extract_schema_element(elem: &ast::SchemaElement) -> Result<Option<StatementFact>, String> {
        match elem {
            ast::SchemaElement::CreateTable(n) => Ok(Self::extract_create_table(n)),
            ast::SchemaElement::CreateView(n) => Ok(Self::extract_create_view(n)),
            ast::SchemaElement::CreateIndex(n) => Ok(Self::extract_create_index(n)),
            ast::SchemaElement::CreateSequence(n) => Ok(Self::extract_create_sequence(n)),
            ast::SchemaElement::CreateTrigger(n) => Ok(Self::extract_create_trigger(n)),
            ast::SchemaElement::Grant(n) => Ok(Self::extract_grant(n)),
            other => Err(format!(
                "statement is not allowed inside CREATE SCHEMA: {}",
                other.syntax().text().to_string().trim()
            )),
        }
    }

    fn qualify_schema_element_fact(fact: &mut StatementFact, schema: &Ident) -> Result<(), String> {
        let qualify = |qn: &mut QualifiedName| -> Result<(), String> {
            match &qn.schema {
                None => {
                    qn.schema = Some(schema.clone());
                    Ok(())
                }
                Some(explicit) if explicit.resolve() == schema.resolve() => Ok(()),
                Some(explicit) => Err(format!(
                    "cannot create objects in schema '{}' inside CREATE SCHEMA '{}'",
                    explicit.resolve(),
                    schema.resolve()
                )),
            }
        };
        match fact {
            StatementFact::CreateTable { name, .. } => qualify(name),
            StatementFact::CreateView { name, .. } => qualify(name),
            StatementFact::CreateIndex { relation, .. } => qualify(relation),
            StatementFact::CreateSequence { name, .. } => qualify(name),
            StatementFact::CreateTrigger { table, .. } => qualify(table),
            StatementFact::CreateDomain(cd) => qualify(&mut cd.name),
            StatementFact::CreateType(ct) => qualify(&mut ct.name),
            StatementFact::CreateFunction(cf) => qualify(&mut cf.name),
            StatementFact::CreateProcedure(cp) => qualify(&mut cp.name),
            _ => Ok(()),
        }
    }
}
