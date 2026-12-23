//! Rule `overbroad-grant`: warns on `GRANT ALL`, grants to `PUBLIC`, or `SUPERUSER`/`BYPASSRLS` role grants.

use crate::_internal::analysis::mutations::Mutation;

use crate::_internal::report::violations::{ObjectKind, Violation, ViolationTier};
use crate::_internal::rules::{Rule, RuleContext, TransitionRecord};

pub(crate) struct OverbroadGrantRule;

impl Rule for OverbroadGrantRule {
    fn id(&self) -> &'static str {
        "overbroad-grant"
    }
    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }
    fn recipe(&self) -> &'static str {
        "Avoid GRANT ALL to public roles. Use granular privileges."
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        self.is_relevant_to(transition.mutation())
    }

    fn not_evaluated_cause(
        &self,
        context: &RuleContext<'_>,
    ) -> Option<crate::_internal::analysis::evidence::EvidenceCode> {
        let cause = context.result().unresolved_cause()?;
        if !context.state().baseline_is_available() {
            return None;
        }
        let pre_state = context.pre_state();
        let missing_target = match context.mutation() {
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity { .. }
                ) =>
            {
                !pre_state.relations.contains_key(&alter.id)
            }
            Mutation::DropPolicy(drop_pol) => !pre_state.relations.contains_key(&drop_pol.table),
            Mutation::AlterPolicy(alter_pol) => {
                matches!(
                    &alter_pol.action,
                    crate::_internal::analysis::facts::AlterPolicyActionFact::AlterOptions {
                        using_always_false: false,
                        using_always_true: false,
                        check_always_true: false,
                        has_using_clause,
                        has_check_clause,
                        ..
                    } if *has_using_clause || *has_check_clause
                ) && !pre_state.relations.contains_key(&alter_pol.table)
            }
            _ => false,
        };
        missing_target.then_some(cause)
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        matches!(
            mutation,
            Mutation::Grant(_)
                | Mutation::Revoke(_)
                | Mutation::AlterDefaultPrivileges(_)
                | Mutation::CreatePolicy(_)
                | Mutation::AlterPolicy(_)
                | Mutation::DropPolicy(_)
                | Mutation::CreateRole(_)
                | Mutation::AlterRole(_)
        ) || matches!(
            mutation,
            Mutation::AlterTable(alter)
                if matches!(
                    alter.action,
                    crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity { .. }
                )
        )
    }

    /// Checks `GRANT` mutations for `PUBLIC` grantees and overly broad `ALL PRIVILEGES` grants.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // Nothing was granted, so there is no privilege to report.
        if context.result().is_noop() {
            return vec![];
        }
        let mut violations = Vec::new();

        // RLS and policy safety checks (FN-H3)
        match context.mutation() {
            Mutation::DropPolicy(drop_pol) => {
                if let Some(rel) = context.pre_state().relations.get(&drop_pol.table) {
                    if rel.row_security == Some(true) {
                    let remaining_all_restrictive = rel
                        .policies
                        .iter()
                        .filter(|p| p.as_str() != drop_pol.name)
                        .all(|p| rel.policy_permissive.get(p) == Some(&false));
                    if rel.policies.len() <= 1 || remaining_all_restrictive {
                        let reason = if rel.policies.len() <= 1 {
                            format!(
                                "Dropping the last RLS policy '{}' on {} blocks all rows for non-owner roles while ROW LEVEL SECURITY remains enabled",
                                drop_pol.name, drop_pol.table
                            )
                        } else {
                            format!(
                                "Dropping RLS policy '{}' on {} leaves only RESTRICTIVE policies while ROW LEVEL SECURITY remains enabled, blocking all rows for non-owner roles",
                                drop_pol.name, drop_pol.table
                            )
                        };
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: drop_pol.table.to_string(),
                            tier: ViolationTier::Tier1,
                            reason,
                            recipe: "Create a PERMISSIVE replacement policy before dropping this policy, or disable ROW LEVEL SECURITY if access control is no longer intended.",
                            dedup_key: None,
                            sql: None,
                        });
                    } else {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: drop_pol.table.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Dropping RLS policy '{}' on {} while ROW LEVEL SECURITY is enabled can block all rows if remaining policies are RESTRICTIVE or cover different commands/roles",
                                drop_pol.name, drop_pol.table
                            ),
                            recipe: "Verify that at least one PERMISSIVE policy still covers the affected commands and roles before dropping this policy.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                    }
                } else if !context.state().baseline_is_available() {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Table,
                        object_name: drop_pol.table.to_string(),
                        tier: ViolationTier::Tier2,
                        reason: format!(
                            "Dropping RLS policy '{}' on {} without a synced baseline: if ROW LEVEL SECURITY is enabled and no other PERMISSIVE policy covers the affected commands/roles, all rows will be denied",
                            drop_pol.name, drop_pol.table
                        ),
                        recipe: "Verify that at least one PERMISSIVE policy remains on this table (or run safe-migrate sync to check existing RLS state).",
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
            Mutation::CreatePolicy(create_pol)
                if create_pol.permissive
                    && (create_pol.using_always_true || create_pol.check_always_true) =>
            {
                let clause = if create_pol.using_always_true {
                    "USING (true)"
                } else {
                    "WITH CHECK (true)"
                };
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Table,
                    object_name: create_pol.table.to_string(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Creating permissive RLS policy '{}' on {} with always-true {} grants unconditional access to targeted roles",
                        create_pol.name, create_pol.table, clause
                    ),
                    recipe: "Restrict the USING / WITH CHECK predicate to the intended tenant or owner condition.",
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::AlterPolicy(alter_pol) => {
                if let crate::_internal::analysis::facts::AlterPolicyActionFact::AlterOptions {
                    using_always_false,
                    using_always_true,
                    check_always_true,
                    has_using_clause,
                    has_check_clause,
                    ..
                } = &alter_pol.action
                {
                    if *using_always_false {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter_pol.table.to_string(),
                            tier: ViolationTier::Tier1,
                            reason: format!(
                                "Altering RLS policy '{}' on {} to USING (false) denies all row visibility to affected roles",
                                alter_pol.name, alter_pol.table
                            ),
                            recipe: "Verify this lockout is intentional; USING (false) causes SELECT/UPDATE/DELETE queries from non-BYPASSRLS roles to see zero rows.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                    if *using_always_true || *check_always_true {
                        let clause = if *using_always_true {
                            "USING (true)"
                        } else {
                            "WITH CHECK (true)"
                        };
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter_pol.table.to_string(),
                            tier: ViolationTier::Tier1,
                            reason: format!(
                                "Altering RLS policy '{}' on {} to always-true {} widens access unconditionally for targeted roles",
                                alter_pol.name, alter_pol.table, clause
                            ),
                            recipe: "Verify that widening this policy will not expose restricted rows or bypass write checks.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                    let rls_enabled_or_unknown = match context
                        .pre_state()
                        .relations
                        .get(&alter_pol.table)
                    {
                        Some(rel) => rel.row_security == Some(true),
                        None => !context.state().baseline_is_available(),
                    };
                    if !*using_always_false
                        && !*using_always_true
                        && !*check_always_true
                        && (*has_using_clause || *has_check_clause)
                        && rls_enabled_or_unknown
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter_pol.table.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Altering RLS policy '{}' predicate on {} while ROW LEVEL SECURITY is enabled may widen row visibility or write permissions",
                                alter_pol.name, alter_pol.table
                            ),
                            recipe: "Verify the updated USING / WITH CHECK predicate does not expose cross-tenant rows or weaken write checks.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::AlterTable(alter) => match &alter.action {
                crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity {
                    enabled: false,
                } => {
                    let should_flag = match context.pre_state().relations.get(&alter.id) {
                        Some(rel) => rel.row_security == Some(true),
                        None => !context.state().baseline_is_available(),
                    };
                    if should_flag {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.to_string(),
                            tier: ViolationTier::Tier1,
                            reason: format!(
                                "Disabling ROW LEVEL SECURITY on {} exposes all rows to every role with table privileges",
                                alter.id
                            ),
                            recipe: "Confirm that removing row-level isolation on this table is intentional and will not leak cross-tenant data.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
                crate::_internal::analysis::mutations::AlterTableActionMutation::SetRowSecurity {
                    enabled: true,
                } => {
                    if let Some(rel) = context.pre_state().relations.get(&alter.id) {
                        if rel.policies.is_empty()
                            || rel
                                .policies
                                .iter()
                                .all(|p| rel.policy_permissive.get(p) == Some(&false))
                        {
                            let reason = if rel.policies.is_empty() {
                                format!(
                                    "Enabling ROW LEVEL SECURITY on {} with no policies blocks all rows for non-owner roles",
                                    alter.id
                                )
                            } else {
                                format!(
                                    "Enabling ROW LEVEL SECURITY on {} with only RESTRICTIVE policies blocks all rows for non-owner roles",
                                    alter.id
                                )
                            };
                            violations.push(Violation {
                                source_range: None,
                                rule_id: self.id(),
                                object_kind: ObjectKind::Table,
                                object_name: alter.id.to_string(),
                                tier: ViolationTier::Tier1,
                                reason,
                                recipe: "Create at least one PERMISSIVE RLS policy before or in the same transaction as ENABLE ROW LEVEL SECURITY.",
                                dedup_key: None,
                                sql: None,
                            });
                        }
                    } else if !context.state().baseline_is_available() {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Table,
                            object_name: alter.id.to_string(),
                            tier: ViolationTier::Tier2,
                            reason: format!(
                                "Enabling ROW LEVEL SECURITY on {} without a synced baseline: cannot verify existing policies; ensure at least one PERMISSIVE policy exists or all non-owner queries will be denied",
                                alter.id
                            ),
                            recipe: "Create at least one PERMISSIVE RLS policy before or in the same transaction as ENABLE ROW LEVEL SECURITY (or run safe-migrate sync to verify existing policies).",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
                _ => {}
            },
            _ => {}
        }

        // FN-M7: Security scope checks (default privileges to PUBLIC, SUPERUSER/BYPASSRLS, REVOKE ALL ON SCHEMA public)
        match context.mutation() {
            Mutation::AlterDefaultPrivileges(adp) => {
                if let crate::_internal::analysis::facts::AlterDefaultPrivilegesActionFact::Grant {
                    grantees,
                    ..
                } = &adp.action
                {
                    let to_public = grantees.iter().any(|g| {
                        matches!(
                            g,
                            crate::_internal::analysis::facts::RoleFact::Named { name, .. }
                                if name.eq_ignore_ascii_case("public")
                        )
                    });
                    if to_public {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Schema,
                            object_name: if adp.in_schemas.is_empty() {
                                "default".to_string()
                            } else {
                                adp.in_schemas.join(", ")
                            },
                            tier: ViolationTier::Tier1,
                            reason: "ALTER DEFAULT PRIVILEGES grants future object privileges to PUBLIC".to_string(),
                            recipe: "Grant default privileges to a specific least-privilege role instead of PUBLIC.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            Mutation::CreateRole(role) if role.is_superuser || role.can_bypass_rls => {
                let mut attrs = Vec::new();
                if role.is_superuser {
                    attrs.push("SUPERUSER");
                }
                if role.can_bypass_rls {
                    attrs.push("BYPASSRLS");
                }
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Role,
                    object_name: role.name.clone(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Creating role '{}' with {} bypasses access controls",
                        role.name,
                        attrs.join(" and ")
                    ),
                    recipe: "Avoid granting SUPERUSER or BYPASSRLS to application or migration roles; use granular privileges and explicit RLS policies.",
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::AlterRole(role)
                if role.is_superuser == Some(true) || role.can_bypass_rls == Some(true) =>
            {
                let role_name = match &role.name {
                    crate::_internal::analysis::facts::RoleFact::Named { name, .. } => name.clone(),
                    _ => "role".to_string(),
                };
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: ObjectKind::Role,
                    object_name: role_name.clone(),
                    tier: ViolationTier::Tier1,
                    reason: format!(
                        "Altering role '{}' to enable SUPERUSER or BYPASSRLS bypasses access controls",
                        role_name
                    ),
                    recipe: "Avoid granting SUPERUSER or BYPASSRLS; use least-privilege role grants instead.",
                    dedup_key: None,
                    sql: None,
                });
            }
            Mutation::Revoke(revoke) => {
                let is_public_schema = matches!(
                    &revoke.target,
                    crate::_internal::analysis::mutations::ResolvedGrantTarget::Schemas(schemas)
                        if schemas.iter().any(|s| s.eq_ignore_ascii_case("public"))
                );
                let from_public = revoke.revokees.iter().any(|r| {
                    matches!(
                        r,
                        crate::_internal::analysis::facts::RoleFact::Named { name, .. }
                            if name.eq_ignore_ascii_case("public")
                    )
                });
                let is_all = matches!(
                    &revoke.privileges,
                    crate::_internal::analysis::facts::PrivilegeSpec::All
                ) || matches!(
                    &revoke.privileges,
                    crate::_internal::analysis::facts::PrivilegeSpec::List(list)
                        if list.iter().any(|p| matches!(p, crate::_internal::analysis::facts::PrivilegeFact::All))
                );
                if is_public_schema && from_public && is_all {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Schema,
                        object_name: "public".to_string(),
                        tier: ViolationTier::Tier2,
                        reason: "REVOKE ALL ON SCHEMA public FROM PUBLIC revokes USAGE as well as CREATE and can break application roles that lack explicit schema USAGE grants".to_string(),
                        recipe: "Prefer REVOKE CREATE ON SCHEMA public FROM PUBLIC, or grant USAGE ON SCHEMA public to application roles first.",
                        dedup_key: None,
                        sql: None,
                    });
                }
            }
            _ => {}
        }

        if let Mutation::Grant(grant) = context.mutation() {
            // Flag grants of dangerous predefined server-access roles
            if let crate::_internal::analysis::mutations::ResolvedGrantTarget::Roles(roles) =
                &grant.target
            {
                const DANGEROUS_PREDEFINED_ROLES: &[&str] = &[
                    "pg_execute_server_program",
                    "pg_write_server_files",
                    "pg_read_server_files",
                    "pg_read_all_data",
                    "pg_write_all_data",
                ];
                for role_id in roles {
                    if DANGEROUS_PREDEFINED_ROLES
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&role_id.name))
                    {
                        violations.push(Violation {
                            source_range: None,
                            rule_id: self.id(),
                            object_kind: ObjectKind::Role,
                            object_name: role_id.name.clone(),
                            tier: ViolationTier::Tier1,
                            reason: format!(
                                "Granting predefined high-privilege role '{}' allows server filesystem, command, or cross-table access",
                                role_id.name
                            ),
                            recipe: "Avoid granting predefined server-access roles in application migrations.",
                            dedup_key: None,
                            sql: None,
                        });
                    }
                }
            }
            let (obj_kind, obj_name) = match &grant.target {
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Tables(tables) => (
                    ObjectKind::Table,
                    tables
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::AllTablesInSchema(
                    schemas,
                ) => (ObjectKind::Schema, schemas.join(", ")),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Roles(roles) => (
                    ObjectKind::Role,
                    roles
                        .iter()
                        .map(|role| role.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Sequences(ids) => (
                    ObjectKind::Sequence,
                    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Functions(ids)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::Routines(ids) => (
                    ObjectKind::Function,
                    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Procedures(ids) => (
                    ObjectKind::Procedure,
                    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Domains(ids) => (
                    ObjectKind::Domain,
                    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Types(ids) => (
                    ObjectKind::Type,
                    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Schemas(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::AllSequencesInSchema(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::AllFunctionsInSchema(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::AllProceduresInSchema(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::AllRoutinesInSchema(names) => (
                    ObjectKind::Schema,
                    names.join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Databases(names) => (
                    ObjectKind::Database,
                    names.join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::Tablespaces(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::ForeignDataWrappers(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::ForeignServers(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::Languages(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::LargeObjects(names)
                | crate::_internal::analysis::mutations::ResolvedGrantTarget::Parameters(names) => (
                    ObjectKind::Unknown,
                    names.join(", "),
                ),
                crate::_internal::analysis::mutations::ResolvedGrantTarget::PropertyGraphs(ids) => (
                    ObjectKind::Unknown,
                    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ),
            };

            let is_public = grant.grantees.iter().any(|g| {
                if let crate::_internal::analysis::facts::RoleFact::Named { name, .. } = g {
                    name == "public"
                } else {
                    false
                }
            });
            if is_public {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),

                    object_kind: obj_kind.clone(),
                    object_name: obj_name.clone(),
                    tier: ViolationTier::Tier1,
                    reason: "Grant to PUBLIC".to_string(),
                    recipe: "GRANT to PUBLIC is almost never intended as it applies to every role.",
                    dedup_key: None,
                    sql: None,
                });
            }

            let is_all_privs = match &grant.privileges {
                crate::_internal::analysis::facts::PrivilegeSpec::All => true,
                crate::_internal::analysis::facts::PrivilegeSpec::List(privs) => privs
                    .iter()
                    .any(|p| matches!(p, crate::_internal::analysis::facts::PrivilegeFact::All)),
            };

            if is_all_privs {
                let every_grantee_owns_every_table = match &grant.target {
                    crate::_internal::analysis::mutations::ResolvedGrantTarget::Tables(tables)
                        if !tables.is_empty() && !grant.grantees.is_empty() =>
                    {
                        grant.grantees.iter().all(|grantee| {
                            let crate::_internal::analysis::facts::RoleFact::Named { name, .. } =
                                grantee
                            else {
                                return false;
                            };
                            // PostgreSQL roles are global, so owner comparison
                            // uses the role name.
                            tables.iter().all(|table_id| {
                                context.state().relation_is_owned_by(table_id, name)
                            })
                        })
                    }
                    _ => false,
                };
                if !every_grantee_owns_every_table {
                    violations.push(Violation {
                        source_range: None,
                        rule_id: self.id(),

                        object_kind: obj_kind.clone(),
                        object_name: obj_name.clone(),
                        tier: ViolationTier::Tier2,
                        reason: "Overbroad Grant: ALL PRIVILEGES".to_string(),
                        recipe: "GRANT ALL PRIVILEGES to a role that is not the owner is risky.",
                        dedup_key: None,
                        sql: None,
                    });
                }
            }

            if grant.with_grant_option {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: obj_kind.clone(),
                    object_name: obj_name.clone(),
                    tier: ViolationTier::Tier2,
                    reason: "Overbroad Grant: WITH GRANT OPTION".to_string(),
                    recipe: "WITH GRANT OPTION allows the grantee to re-grant privileges, widening the blast radius.",
                    dedup_key: None,
                    sql: None,
                });
            }

            let with_admin_option = grant.role_options.iter().any(|opt| {
                matches!(
                    opt,
                    crate::_internal::analysis::facts::RoleMembershipOptionFact::Admin(true)
                )
            });
            if with_admin_option {
                violations.push(Violation {
                    source_range: None,
                    rule_id: self.id(),
                    object_kind: obj_kind,
                    object_name: obj_name,
                    tier: ViolationTier::Tier2,
                    reason: "Overbroad Grant: WITH ADMIN OPTION".to_string(),
                    recipe: "WITH ADMIN OPTION allows the grantee to grant or revoke membership in this role, widening the privilege blast radius.",
                    dedup_key: None,
                    sql: None,
                });
            }
        }
        violations
    }
}

pub(crate) struct SecurityDefinerWithoutSearchPathRule;

impl SecurityDefinerWithoutSearchPathRule {
    fn has_security_definer(options: &[crate::_internal::analysis::facts::FuncOptionFact]) -> bool {
        let mut is_definer = false;
        for opt in options {
            if let crate::_internal::analysis::facts::FuncOptionFact::Security(sec) = opt {
                is_definer = matches!(
                    sec,
                    crate::_internal::analysis::facts::SecurityKind::Definer
                );
            }
        }
        is_definer
    }

    fn is_safe_pinned_search_path(raw: &str) -> bool {
        let trimmed = raw.trim().trim_matches('\'').trim();
        if trimmed.is_empty() || trimmed == r#""""# {
            return true;
        }
        for entry in trimmed.split(',') {
            let schema = entry
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_ascii_lowercase();
            if schema == "public" || schema == "$user" {
                return false;
            }
        }
        true
    }

    fn sets_safe_search_path(
        options: &[crate::_internal::analysis::facts::FuncOptionFact],
    ) -> bool {
        let mut safe_search_path = false;
        for opt in options {
            match opt {
                crate::_internal::analysis::facts::FuncOptionFact::Set {
                    name,
                    value,
                    from_current_or_default,
                    is_default,
                } if name.eq_ignore_ascii_case("search_path") => {
                    safe_search_path = !*is_default
                        && !*from_current_or_default
                        && value
                            .as_deref()
                            .is_some_and(Self::is_safe_pinned_search_path);
                }
                crate::_internal::analysis::facts::FuncOptionFact::Reset(name)
                    if name.eq_ignore_ascii_case("search_path")
                        || name.eq_ignore_ascii_case("all") =>
                {
                    safe_search_path = false;
                }
                _ => {}
            }
        }
        safe_search_path
    }

    fn modifies_search_path(options: &[crate::_internal::analysis::facts::FuncOptionFact]) -> bool {
        options.iter().any(|opt| match opt {
            crate::_internal::analysis::facts::FuncOptionFact::Set { name, .. } => {
                name.eq_ignore_ascii_case("search_path")
            }
            crate::_internal::analysis::facts::FuncOptionFact::Reset(name) => {
                name.eq_ignore_ascii_case("search_path") || name.eq_ignore_ascii_case("all")
            }
            _ => false,
        })
    }

    fn evaluate_alter_routine_options(
        &self,
        context: &RuleContext<'_>,
        id: &crate::_internal::ast::identifiers::ObjectId,
        options: &[crate::_internal::analysis::facts::FuncOptionFact],
        stmt_label: &str,
        fallback_kind: ObjectKind,
    ) -> Vec<Violation> {
        let func = match context.state().local.functions.get(id) {
            Some(crate::_internal::model::function::FunctionOverlay::Present(f)) => Some(f),
            _ => None,
        };
        let is_definer_now = func.map_or_else(
            || Self::has_security_definer(options),
            |f| f.security == crate::_internal::model::function::SecurityMode::Definer,
        );
        let has_safe_pin_now = func.map_or_else(
            || Self::sets_safe_search_path(options),
            |f| {
                f.search_path_config()
                    .is_some_and(Self::is_safe_pinned_search_path)
            },
        );
        let touches_security_or_path =
            Self::has_security_definer(options) || Self::modifies_search_path(options);

        if is_definer_now && touches_security_or_path && !has_safe_pin_now {
            let object_kind = match func.map(|f| f.routine_kind) {
                Some(crate::_internal::model::function::RoutineKind::Procedure) => {
                    ObjectKind::Procedure
                }
                Some(_) => ObjectKind::Function,
                None => fallback_kind,
            };
            return vec![Violation {
                source_range: None,
                rule_id: self.id(),
                object_kind,
                object_name: id.to_string(),
                tier: self.default_tier(),
                reason: format!(
                    "{stmt_label} leaves SECURITY DEFINER routine '{}' without a safe pinned SET search_path",
                    id
                ),
                recipe: self.recipe(),
                dedup_key: None,
                sql: None,
            }];
        }
        Vec::new()
    }
}

impl Rule for SecurityDefinerWithoutSearchPathRule {
    fn id(&self) -> &'static str {
        "security-definer-without-search-path"
    }

    fn default_tier(&self) -> ViolationTier {
        ViolationTier::Tier2
    }

    fn recipe(&self) -> &'static str {
        "Add SET search_path = pg_catalog, pg_temp (or an explicit safe schema list) to SECURITY DEFINER functions and procedures to prevent search_path privilege escalation."
    }

    fn evaluates_when_unresolved(&self, transition: &TransitionRecord<'_>) -> bool {
        match transition.mutation() {
            Mutation::CreateFunction(_) | Mutation::CreateProcedure(_) => true,
            Mutation::AlterFunction(f) => matches!(
                &f.action,
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(opts)
                    if Self::has_security_definer(opts)
            ),
            Mutation::AlterProcedure(p) => matches!(
                &p.action,
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(opts)
                    if Self::has_security_definer(opts)
            ),
            Mutation::AlterRoutine(r) => matches!(
                &r.action,
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(opts)
                    if Self::has_security_definer(opts)
            ),
            _ => false,
        }
    }

    fn is_relevant_to(&self, mutation: &Mutation) -> bool {
        match mutation {
            Mutation::CreateFunction(_) | Mutation::CreateProcedure(_) => true,
            Mutation::AlterFunction(f) => matches!(
                f.action,
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(_)
            ),
            Mutation::AlterProcedure(p) => matches!(
                p.action,
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(_)
            ),
            Mutation::AlterRoutine(r) => matches!(
                r.action,
                crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(_)
            ),
            _ => false,
        }
    }

    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        if context.result().is_noop() || context.result().is_conflict() {
            return Vec::new();
        }
        match context.mutation() {
            Mutation::CreateFunction(f) => {
                if Self::has_security_definer(&f.options)
                    && !Self::sets_safe_search_path(&f.options)
                {
                    return vec![Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Function,
                        object_name: f.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "SECURITY DEFINER routine '{}' does not pin a safe SET search_path, allowing callers to hijack unqualified object resolution",
                            f.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    }];
                }
            }
            Mutation::CreateProcedure(p) => {
                if Self::has_security_definer(&p.options)
                    && !Self::sets_safe_search_path(&p.options)
                {
                    return vec![Violation {
                        source_range: None,
                        rule_id: self.id(),
                        object_kind: ObjectKind::Procedure,
                        object_name: p.id.to_string(),
                        tier: self.default_tier(),
                        reason: format!(
                            "SECURITY DEFINER routine '{}' does not pin a safe SET search_path, allowing callers to hijack unqualified object resolution",
                            p.id
                        ),
                        recipe: self.recipe(),
                        dedup_key: None,
                        sql: None,
                    }];
                }
            }
            Mutation::AlterFunction(f) => {
                if let crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    options,
                ) = &f.action
                {
                    return self.evaluate_alter_routine_options(
                        context,
                        &f.id,
                        options,
                        "ALTER FUNCTION",
                        ObjectKind::Function,
                    );
                }
            }
            Mutation::AlterProcedure(p) => {
                if let crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    options,
                ) = &p.action
                {
                    return self.evaluate_alter_routine_options(
                        context,
                        &p.id,
                        options,
                        "ALTER PROCEDURE",
                        ObjectKind::Procedure,
                    );
                }
            }
            Mutation::AlterRoutine(r) => {
                if let crate::_internal::analysis::facts::AlterFunctionAction::OptionsChange(
                    options,
                ) = &r.action
                {
                    return self.evaluate_alter_routine_options(
                        context,
                        &r.id,
                        options,
                        "ALTER ROUTINE",
                        ObjectKind::Function,
                    );
                }
            }
            _ => {}
        }
        Vec::new()
    }
}
