//! Rule `volatile-default`: warns when a column default uses a volatile function (`random()`, `gen_random_uuid()`, etc.).

use crate::_internal::analysis::mutations::Mutation;

use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext};

pub(crate) struct VolatileDefaultRule;

impl Rule for VolatileDefaultRule {
    fn id(&self) -> &'static str {
        "volatile-default"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }
    fn recipe(&self) -> &'static str {
        "Volatile defaults (such as random() or gen_random_uuid()) cannot use PostgreSQL 11+ fast-default metadata on ALTER TABLE ... ADD COLUMN and force a full table rewrite under ACCESS EXCLUSIVE; add the column nullable, backfill in batches, then set the default."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.columns.iter().any(|col| col.default.is_some()),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddColumn {
                    default: Some(_),
                    ..
                } | crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                    default: Some(_),
                    ..
                }
            ),
            _ => false,
        }
    }

    /// Inspects `CREATE TABLE` and `ALTER TABLE ... ADD COLUMN / SET DEFAULT` expressions for volatile functions.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // The statement was skipped, so no default was created.
        if context.result().is_noop() {
            return vec![];
        }
        let mut violations = Vec::new();

        if let Mutation::CreateTable(c) = context.mutation() {
            for col in &c.columns {
                if let Some(def) = &col.default
                    && context.state().expr_calls_volatile_function(def)
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: c.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("Volatile default expression on {}.{}", c.id, col.name),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
        }

        if let Mutation::AlterTable(a) = context.mutation() {
            match &a.action {
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddColumn {
                    name,
                    default: Some(def),
                    ..
                } if context.state().expr_calls_volatile_function(def) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("Volatile default expression on {}.{}", a.id, name),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
                crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                    column,
                    default: Some(def),
                } if context.state().expr_calls_volatile_function(def) => {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!("Volatile default expression on {}.{}", a.id, column),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
                _ => {}
            }
        }

        violations
    }
}

pub(crate) struct VolatileCheckConstraintRule;

impl Rule for VolatileCheckConstraintRule {
    fn id(&self) -> &'static str {
        "volatile-check-constraint"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Avoid non-immutable (STABLE or VOLATILE) functions such as now(), clock_timestamp(), or random() in CHECK constraints; enforce time-dependent invariants in triggers or application logic so existing rows remain valid during pg_dump/pg_restore and updates."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateTable(c) => c.table_constraints.iter().any(|tc| {
                matches!(
                    tc,
                    crate::_internal::analysis::facts::TableConstraintFact::Check {
                        expr: Some(_),
                        ..
                    }
                )
            }),
            Mutation::AlterTable(alter) => matches!(
                &alter.action,
                crate::_internal::analysis::mutations::AlterTableActionMutation::AddCheckConstraint {
                    expr: Some(_),
                    ..
                }
            ),
            Mutation::CreateDomain(d) => d.constraints.iter().any(|c| {
                matches!(
                    c,
                    crate::_internal::analysis::facts::DomainConstraintFact::Check(_)
                )
            }),
            Mutation::AlterDomain(d) => matches!(
                &d.action,
                Some(
                    crate::_internal::analysis::facts::AlterDomainActionFact::AddConstraint(
                        crate::_internal::analysis::facts::DomainConstraintFact::Check(_)
                    )
                )
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        let mut violations = Vec::new();
        match context.mutation() {
            Mutation::CreateTable(c) => {
                for tc in &c.table_constraints {
                    if let crate::_internal::analysis::facts::TableConstraintFact::Check {
                        constraint_name,
                        expr: Some(expr),
                        ..
                    } = tc
                        && context.state().expr_calls_non_immutable_function(expr)
                    {
                        let label = constraint_name
                            .as_deref()
                            .map(|n| format!("CHECK constraint '{n}'"))
                            .unwrap_or_else(|| "CHECK constraint".to_string());
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: c.id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "{label} on {} calls a non-immutable function, which can invalidate existing rows over time and break dumps/restores",
                                c.id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterTable(a) => {
                if let crate::_internal::analysis::mutations::AlterTableActionMutation::AddCheckConstraint {
                    constraint_name,
                    expr: Some(expr),
                    ..
                } = &a.action
                    && context.state().expr_calls_non_immutable_function(expr)
                {
                    let label = constraint_name
                        .as_deref()
                        .map(|n| format!("CHECK constraint '{n}'"))
                        .unwrap_or_else(|| "CHECK constraint".to_string());
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: a.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "{label} on {} calls a non-immutable function, which can invalidate existing rows over time and break dumps/restores",
                            a.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
            Mutation::CreateDomain(d) => {
                for c in &d.constraints {
                    if let crate::_internal::analysis::facts::DomainConstraintFact::Check(check) = c
                        && context.state().expr_calls_non_immutable_function(&check.expression)
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Type,
                            object_name: d.id.to_string(),
                            tier: self.default_tier(),
                            reason: format!(
                                "Domain CHECK constraint on {} calls a non-immutable function",
                                d.id
                            ),
                            recipe: self.recipe(),
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterDomain(d) => {
                if let Some(
                    crate::_internal::analysis::facts::AlterDomainActionFact::AddConstraint(
                        crate::_internal::analysis::facts::DomainConstraintFact::Check(check),
                    ),
                ) = &d.action
                    && context.state().expr_calls_non_immutable_function(&check.expression)
                {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Type,
                        object_name: d.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "Domain CHECK constraint on {} calls a non-immutable function",
                            d.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
            _ => {}
        }
        violations
    }
}

pub(crate) struct BanSetDefaultRule;

impl Rule for BanSetDefaultRule {
    fn id(&self) -> &'static str {
        "ban-set-default"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier3
    }

    fn recipe(&self) -> &'static str {
        "Changing a column default silently alters omitted values written by N-1 application instances. Have writers specify the value explicitly before changing the column default."
    }

    fn evaluates_when_unresolved(
        &self,
        transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                        default: Some(_),
                        ..
                    }
                )
        )
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        if let Mutation::AlterTable(alter) = context.mutation()
            && let crate::_internal::analysis::mutations::AlterTableActionMutation::SetDefault {
                column,
                default: Some(_),
            } = &alter.action
        {
            let is_baseline_column = match context.pre_state().relations.get(&alter.id) {
                Some(rel) => {
                    rel.persistence != crate::_internal::model::relation::Persistence::Temporary
                        && rel.generation == 0
                        && !rel.migration_added_columns.contains(column)
                }
                None => !context.state().baseline_is_available(),
            };
            if is_baseline_column {
                return vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: alter.id.column_name(column),
                    tier: self.default_tier(),
                    reason: format!(
                        "Changing DEFAULT on baseline column {}.{} alters omitted values written by N-1 application instances",
                        alter.id, column
                    ),
                    recipe: self.recipe(),
                    dedup_key: None,
                    sql: None,
                }];
            }
        }
        Vec::new()
    }
}

pub(crate) struct ImplicitLibcCollationRule;

impl ImplicitLibcCollationRule {
    fn strip_schema_qualifier(ident: &str) -> &str {
        let mut in_quotes = false;
        let mut last_unquoted_dot = None;
        let bytes = ident.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_quotes = !in_quotes;
            } else if bytes[i] == b'.' && !in_quotes {
                last_unquoted_dot = Some(i);
            }
            i += 1;
        }
        match last_unquoted_dot {
            Some(pos) => &ident[pos + 1..],
            None => ident,
        }
    }

    fn is_safe_collation_name(name: &str) -> bool {
        let norm = Self::normalize_pg_ident(name).to_ascii_lowercase();
        matches!(
            norm.as_str(),
            "c" | "posix"
                | "ucs_basic"
                | "pg_c_utf8"
                | "pg_unicode_fast"
                | "c.utf-8"
                | "c.utf8"
                | "unicode"
        ) || norm.ends_with("-x-icu")
    }

    fn is_safe_non_libc_collation(collation: &str) -> bool {
        let trimmed = collation.trim();
        if Self::is_safe_collation_name(trimmed) {
            return true;
        }
        let local = Self::strip_schema_qualifier(trimmed);
        if local != trimmed && Self::is_safe_collation_name(local) {
            return true;
        }
        // Handle pre-unquoted schema-qualified names whose collation itself contains a dot (e.g. `pg_catalog.C.UTF-8`).
        if let Some((_, rest)) = trimmed.split_once('.') {
            return Self::is_safe_collation_name(rest);
        }
        false
    }

    fn is_text_or_char_type(ty: &str) -> bool {
        let base = ty
            .trim()
            .split('(')
            .next()
            .unwrap_or(ty)
            .trim()
            .rsplit('.')
            .next()
            .unwrap_or(ty)
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        matches!(
            base.as_str(),
            "text"
                | "varchar"
                | "character varying"
                | "char"
                | "bpchar"
                | "character"
                | "citext"
                | "name"
        )
    }

    fn normalize_pg_ident(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            trimmed[1..trimmed.len() - 1].replace("\"\"", "\"")
        } else {
            trimmed.to_ascii_lowercase()
        }
    }

    /// Parses each column partition key together with its own explicit `COLLATE` clause (if any)
    /// so multi-column `PARTITION BY RANGE` keys are validated independently.
    fn extract_partition_key_collations(
        partition_by: Option<&str>,
        fallback_keys: &[(String, String)],
    ) -> Vec<(String, Option<String>)> {
        use squawk_syntax::ast::{AstNode, Expr, SourceFile, Stmt};

        if let Some(pb) = partition_by {
            let parsed = SourceFile::parse(&format!("CREATE TABLE __key () {pb}"));
            if parsed.errors().is_empty()
                && parsed.tree().stmts().count() == 1
                && let Some(Stmt::CreateTable(create_table)) = parsed.tree().stmts().next()
                && let Some(partition) = create_table.partition_by()
                && let Some(list) = partition.partition_item_list()
            {
                let mut keys = Vec::new();
                for item in list.partition_items() {
                    let mut expr = match item.expr() {
                        Some(e) => e,
                        None => continue,
                    };
                    let mut explicit_collation: Option<String> = None;
                    loop {
                        match expr {
                            Expr::Collate(collate) => {
                                if explicit_collation.is_none() {
                                    explicit_collation = collate
                                        .collation_ref()
                                        .map(|r| r.syntax().text().to_string());
                                }
                                match collate.expr() {
                                    Some(inner) => expr = inner,
                                    None => break,
                                }
                            }
                            Expr::ParenExpr(paren) => match paren.expr() {
                                Some(inner) => expr = inner,
                                None => break,
                            },
                            Expr::NameRef(name) => {
                                keys.push((
                                    Self::normalize_pg_ident(&name.syntax().text().to_string()),
                                    explicit_collation,
                                ));
                                break;
                            }
                            _ => break,
                        }
                    }
                }
                return keys;
            }
        }
        fallback_keys
            .iter()
            .map(|(col, _)| (Self::normalize_pg_ident(col), None))
            .collect()
    }
}

impl Rule for ImplicitLibcCollationRule {
    fn id(&self) -> &'static str {
        "implicit-libc-collation"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Specify LOCALE_PROVIDER = icu (or builtin on PostgreSQL 17+) on CREATE DATABASE, and use an explicit ICU or C/POSIX collation on text range-partition keys to avoid silent index and partition corruption across OS glibc upgrades."
    }

    fn evaluates_when_unresolved(
        &self,
        _transition: &crate::_internal::rules::TransitionRecord<'_>,
    ) -> bool {
        true
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateDatabase(_) => true,
            Mutation::CreateTable(ct) => {
                ct.persistence
                    != crate::_internal::analysis::mutations::PersistenceMutation::Temporary
                    && ct
                        .partition_strategy
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("RANGE"))
            }
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_conflict() || context.result().is_noop() {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateDatabase(cd) => {
                let provider = cd.options.iter().rev().find_map(|opt| match opt {
                    crate::_internal::analysis::facts::DatabaseOptionFact::Named(k, val)
                        if k.eq_ignore_ascii_case("locale_provider") =>
                    {
                        Some(val)
                    }
                    _ => None,
                });
                let uses_non_libc = matches!(
                    provider,
                    Some(crate::_internal::analysis::facts::DatabaseOptionValue::Literal(Some(v)))
                        if !v.trim().eq_ignore_ascii_case("libc")
                );
                if uses_non_libc {
                    return Vec::new();
                }
                vec![Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Database,
                    object_name: cd.name.clone(),
                    tier: self.default_tier(),
                    reason: format!(
                        "CREATE DATABASE {} uses the OS libc locale provider (default or explicit), which risks B-tree index corruption across OS/glibc upgrades",
                        cd.name
                    ),
                    recipe: self.recipe(),
                    dedup_key: Some(format!("{}_db_{}", self.id(), cd.name)),
                    sql: None,
                }]
            }
            Mutation::CreateTable(ct) => {
                if ct.persistence
                    == crate::_internal::analysis::mutations::PersistenceMutation::Temporary
                    || !ct
                        .partition_strategy
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("RANGE"))
                {
                    return Vec::new();
                }
                let key_collations = Self::extract_partition_key_collations(
                    ct.partition_by.as_deref(),
                    &ct.partition_keys,
                );
                let mut violations = Vec::new();
                for (key_col, key_collation) in &key_collations {
                    let Some(col) = ct
                        .columns
                        .iter()
                        .find(|c| Self::normalize_pg_ident(&c.name) == *key_col)
                    else {
                        continue;
                    };
                    let Some(ty) = col.ty.as_deref() else {
                        continue;
                    };
                    if !Self::is_text_or_char_type(ty) {
                        continue;
                    }
                    let effective_collation = key_collation.as_deref().or(col.collation.as_deref());
                    if effective_collation.is_some_and(Self::is_safe_non_libc_collation) {
                        continue;
                    }
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: format!("{}.{}", ct.id, col.name),
                        tier: self.default_tier(),
                        reason: format!(
                            "CREATE TABLE {} partitions by RANGE on text column '{}' without an explicit non-libc collation (ICU or C/POSIX), risking partition boundary corruption across OS/glibc upgrades",
                            ct.id, col.name
                        ),
                        recipe: self.recipe(),
                        dedup_key: Some(format!("{}_part_{}_{}", self.id(), ct.id, col.name)),
                        sql: None,
                    });
                }
                violations
            }
            _ => Vec::new(),
        }
    }
}
