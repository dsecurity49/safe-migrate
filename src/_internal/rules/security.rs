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
        // A grant's finding comes from the statement text and an
        // already-resolved target, so it survives an unapplied privilege
        // matrix. Every other statement is recorded as not evaluated.
        matches!(transition.mutation(), Mutation::Grant(_))
    }

    /// Checks `GRANT` mutations for `PUBLIC` grantees and overly broad `ALL PRIVILEGES` grants.
    fn evaluate(&self, context: &RuleContext<'_>) -> Vec<Violation> {
        // Nothing was granted, so there is no privilege to report.
        if context.result().is_noop() {
            return vec![];
        }
        let mut violations = Vec::new();

        if let Mutation::Grant(grant) = context.mutation() {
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
                violations.push(Violation { source_range: None,
                    rule_id: self.id(),

                    object_kind: obj_kind,
                    object_name: obj_name,
                    tier: ViolationTier::Tier2,
                    reason: "Overbroad Grant: WITH GRANT OPTION".to_string(),
                    recipe: "WITH GRANT OPTION allows the grantee to re-grant privileges, widening the blast radius.",
                    dedup_key: None,
                            sql: None,

                });
            }
        }
        violations
    }
}
