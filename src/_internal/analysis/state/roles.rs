//! Role identity resolution, membership graph traversal, privilege validation, and ownership
//! bulk operations (`ALTER DEFAULT PRIVILEGES`, `REASSIGN OWNED`, `DROP OWNED`).

use super::*;

impl AnalysisState {
    /// Expand `ALL` into its concrete privileges and reject `MAINTAIN` on
    /// servers older than PostgreSQL 17.
    pub(super) fn resolve_grant_privileges(
        &mut self,
        spec: &crate::_internal::analysis::facts::PrivilegeSpec,
    ) -> Result<HashSet<Privilege>, MutationResult> {
        let version = self.pg_version();
        let supports_maintain = version.satisfies(|version| version >= 170_000);
        match spec {
            crate::_internal::analysis::facts::PrivilegeSpec::All => {
                let mut privileges = [
                    Privilege::Select,
                    Privilege::Insert,
                    Privilege::Update,
                    Privilege::Delete,
                    Privilege::Truncate,
                    Privilege::References,
                    Privilege::Trigger,
                ]
                .into_iter()
                .collect::<HashSet<_>>();
                if supports_maintain {
                    privileges.insert(Privilege::Maintain);
                } else if version.num().is_none() {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                }
                Ok(privileges)
            }
            crate::_internal::analysis::facts::PrivilegeSpec::List(list) => {
                let mut privileges = HashSet::new();
                for privilege in list {
                    match privilege {
                        crate::_internal::analysis::facts::PrivilegeFact::Select => {
                            privileges.insert(Privilege::Select);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::Insert => {
                            privileges.insert(Privilege::Insert);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::Update => {
                            privileges.insert(Privilege::Update);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::Delete => {
                            privileges.insert(Privilege::Delete);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::Truncate => {
                            privileges.insert(Privilege::Truncate);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::References => {
                            privileges.insert(Privilege::References);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::Trigger => {
                            privileges.insert(Privilege::Trigger);
                        }
                        crate::_internal::analysis::facts::PrivilegeFact::Maintain => {
                            match version.num() {
                                Some(version) if version < 170_000 => {
                                    return Err(MutationResult::conflict(
                                        "privilege MAINTAIN requires PostgreSQL 17+".to_string(),
                                    ));
                                }
                                Some(_) => {
                                    privileges.insert(Privilege::Maintain);
                                }
                                None => {
                                    return Err(self.unresolved(EvidenceCode::UnsupportedSemantics));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(privileges)
            }
        }
    }

    pub(super) fn resolve_role_name(
        role: &crate::_internal::analysis::facts::RoleFact,
        current_role: &str,
        session_role: &str,
    ) -> Option<ObjectId> {
        let name = match role {
            crate::_internal::analysis::facts::RoleFact::Named { name, .. } => Some(name.clone()),
            crate::_internal::analysis::facts::RoleFact::CurrentUser
            | crate::_internal::analysis::facts::RoleFact::CurrentRole => {
                Some(current_role.to_string())
            }
            crate::_internal::analysis::facts::RoleFact::SessionUser => {
                Some(session_role.to_string())
            }
            crate::_internal::analysis::facts::RoleFact::Unknown => None,
        }?;
        Some(ObjectId::new("", name))
    }

    pub(crate) fn role_fact_identity(
        &self,
        role: &crate::_internal::analysis::facts::RoleFact,
    ) -> Option<(String, bool)> {
        match role {
            crate::_internal::analysis::facts::RoleFact::Named { name, .. } => {
                Some((name.clone(), true))
            }
            crate::_internal::analysis::facts::RoleFact::CurrentUser
            | crate::_internal::analysis::facts::RoleFact::CurrentRole => Some((
                self.local.current_role.clone(),
                self.local.current_role_known,
            )),
            crate::_internal::analysis::facts::RoleFact::SessionUser => Some((
                self.local.session_role.clone(),
                self.local.session_role_known,
            )),
            crate::_internal::analysis::facts::RoleFact::Unknown => None,
        }
    }

    pub(super) fn present_role(
        &self,
        name: &str,
    ) -> Option<&crate::_internal::model::role::RoleState> {
        match self.local.roles.get(&ObjectId::new("", name)) {
            Some(crate::_internal::model::role::RoleOverlay::Present(role)) => Some(role),
            _ => None,
        }
    }

    pub(super) fn can_set_role_to(&self, target: &str) -> Option<bool> {
        if matches!(
            self.local.roles.get(&ObjectId::new("", target)),
            Some(crate::_internal::model::role::RoleOverlay::Dropped)
        ) {
            return Some(false);
        }
        if !self.local.roles_known || !self.local.session_role_known {
            return None;
        }
        if self.present_role(target).is_none() {
            return Some(false);
        }
        if self.local.session_role == target {
            return Some(true);
        }
        let session = self.present_role(&self.local.session_role)?;
        if session.is_superuser {
            return Some(true);
        }

        let mut pending = session.can_set_role_to.clone();
        let mut visited = HashSet::new();
        while let Some(role_id) = pending.pop() {
            if !visited.insert(role_id.clone()) {
                continue;
            }
            if role_id.name == target {
                return Some(true);
            }
            if let Some(role) = self.present_role(&role_id.name) {
                pending.extend(role.can_set_role_to.iter().cloned());
            }
        }
        Some(false)
    }

    /// Resolve a direct or inherited relation privilege for a role. ACL rows
    /// are direct grants. PostgreSQL 15 and earlier gate every membership
    /// traversal on the member role's `INHERIT` attribute; PostgreSQL 16+
    /// instead gates it on each membership's `INHERIT` option. Unknown role
    /// catalogs or server versions deliberately return `None` rather than
    /// turning incomplete authorization evidence into an exact decision.
    pub(super) fn effective_relation_privilege(
        &self,
        relation: &crate::_internal::model::relation::RelationState,
        role: &ObjectId,
        privilege: Privilege,
        grant_option: bool,
    ) -> Option<bool> {
        if !self.local.roles_known {
            return None;
        }
        let mut pending = vec![role.clone()];
        let mut visited = HashSet::new();
        while let Some(candidate) = pending.pop() {
            if !visited.insert(candidate.clone()) {
                continue;
            }
            if if grant_option {
                relation
                    .privileges
                    .has_direct_grant_option(&candidate, privilege)
            } else {
                relation
                    .privileges
                    .has_direct_privilege(&candidate, privilege)
            } {
                return Some(true);
            }
            let role_state = self.present_role(&candidate.name)?;
            match self.pg_version().num() {
                Some(version) if version >= 160_000 => {
                    pending.extend(role_state.can_inherit_from.iter().cloned());
                }
                Some(_) if role_state.inherits => {
                    pending.extend(role_state.can_inherit_from.iter().cloned());
                }
                Some(_) => {}
                None => return None,
            }
        }
        Some(false)
    }

    /// Determine whether a role can administer a target role through its
    /// effective privilege path. PostgreSQL uses this check for role
    /// membership GRANT and REVOKE authorization.
    pub(super) fn has_admin_privileges_on_role(
        &self,
        member: &ObjectId,
        target: &ObjectId,
    ) -> Option<bool> {
        if !self.local.roles_known {
            return None;
        }
        let mut pending = vec![member.clone()];
        let mut visited = HashSet::new();
        while let Some(candidate) = pending.pop() {
            if !visited.insert(candidate.clone()) {
                continue;
            }
            let role = self.present_role(&candidate.name)?;
            if (candidate == *member && role.is_superuser)
                || role.can_administer_membership.contains(target)
            {
                return Some(true);
            }
            match self.pg_version().num() {
                Some(version) if version >= 160_000 => {
                    pending.extend(role.can_inherit_from.iter().cloned());
                }
                Some(_) if role.inherits => {
                    pending.extend(role.can_inherit_from.iter().cloned());
                }
                Some(_) => {}
                None => return None,
            }
        }
        Some(false)
    }

    pub(super) fn grantor_identity(
        &self,
        granted_by: Option<&crate::_internal::analysis::facts::RoleFact>,
    ) -> Option<ObjectId> {
        granted_by
            .and_then(|fact| {
                self.role_fact_identity(fact)
                    .map(|(name, _)| ObjectId::new("", name))
            })
            .or_else(|| {
                self.local
                    .current_role_known
                    .then(|| ObjectId::new("", self.local.current_role.clone()))
            })
    }

    /// Identity attributed to a role-membership grantor. Role grants differ
    /// from object grants: PostgreSQL 16 and later route an implicit grantor
    /// through `BOOTSTRAP_SUPERUSERID` when the session user is a superuser,
    /// so a superuser session records the *bootstrap* role instead of the
    /// session role. An explicit `GRANTED BY` always wins; otherwise a known
    /// superuser maps to the cached bootstrap name, and any other role uses
    /// itself. `None` means the attribution cannot be resolved statically.
    pub(super) fn role_membership_grantor(
        &self,
        granted_by: Option<&crate::_internal::analysis::facts::RoleFact>,
    ) -> Option<ObjectId> {
        granted_by
            .and_then(|fact| {
                self.role_fact_identity(fact)
                    .map(|(name, _)| ObjectId::new("", name))
            })
            .or_else(|| {
                if !self.local.current_role_known {
                    return None;
                }
                let current = ObjectId::new("", self.local.current_role.clone());
                let is_superuser = matches!(
                    self.local.roles.get(&current),
                    Some(crate::_internal::model::role::RoleOverlay::Present(role))
                        if role.is_superuser
                );
                if is_superuser {
                    match self.pg_version().num() {
                        Some(version) if version >= 160_000 => self
                            .local
                            .bootstrap_superuser
                            .as_ref()
                            .map(|name| ObjectId::new("", name.clone())),
                        Some(_) => Some(current),
                        None => None,
                    }
                } else {
                    Some(current)
                }
            })
    }

    /// Index of the role-membership record for this exact
    /// (member, role, grantor) triple, if present.
    pub(super) fn membership_record_index(
        &self,
        member: &ObjectId,
        role: &ObjectId,
        grantor: &ObjectId,
    ) -> Option<usize> {
        self.local
            .role_membership_grantors
            .iter()
            .position(|record| {
                &record.member == member && &record.role == role && &record.grantor == grantor
            })
    }

    /// Whether the member still holds the ADMIN option on `role` through a
    /// record other than `exclude`, mirroring PostgreSQL's
    /// `would_still_have_admin_option`.
    pub(super) fn membership_admin_from_other_record(
        &self,
        member: &ObjectId,
        role: &ObjectId,
        exclude: Option<usize>,
    ) -> bool {
        self.local
            .role_membership_grantors
            .iter()
            .enumerate()
            .any(|(index, record)| {
                Some(index) != exclude
                    && &record.member == member
                    && &record.role == role
                    && record.admin
            })
    }

    /// Rebuild a member's option-vector projection from its membership
    /// records.  The effective projection is the union of the per-grantor
    /// records, matching both `load_roles` aggregation and the live option
    /// vectors the differential harness compares against.  No-op when the
    /// provenance set is incomplete.
    pub(super) fn reconcile_membership_projection(&mut self, member: &ObjectId) {
        if !self.local.role_membership_grantors_complete {
            return;
        }
        let Some(crate::_internal::model::role::RoleOverlay::Present(role)) =
            self.local.roles.get_mut(member)
        else {
            return;
        };
        role.member_of.clear();
        role.can_administer_membership.clear();
        role.can_inherit_from.clear();
        role.can_set_role_to.clear();
        for record in &self.local.role_membership_grantors {
            if &record.member != member {
                continue;
            }
            if !role.member_of.contains(&record.role) {
                role.member_of.push(record.role.clone());
            }
            if record.admin && !role.can_administer_membership.contains(&record.role) {
                role.can_administer_membership.push(record.role.clone());
            }
            if record.inherit && !role.can_inherit_from.contains(&record.role) {
                role.can_inherit_from.push(record.role.clone());
            }
            if record.set && !role.can_set_role_to.contains(&record.role) {
                role.can_set_role_to.push(record.role.clone());
            }
        }
        // Reuse the role vector ordering the synchronizer produces: empty
        // edge lists carry no ordering constraint, and the harness compares
        // both live options and sim projections as unordered sets.
    }

    pub(super) fn authorize_relation_grant(
        &self,
        relation: &crate::_internal::model::relation::RelationState,
        privileges: &HashSet<Privilege>,
        grantor: Option<&ObjectId>,
    ) -> Option<bool> {
        let grantor = grantor?;
        let role = self.present_role(&grantor.name)?;
        if role.is_superuser || relation.owner == *grantor {
            return Some(true);
        }
        for privilege in privileges {
            if self.effective_relation_privilege(relation, grantor, *privilege, true) != Some(true)
            {
                return Some(false);
            }
        }
        Some(true)
    }

    pub(super) fn can_set_session_authorization_to(&self, target: &str) -> Option<bool> {
        if matches!(
            self.local.roles.get(&ObjectId::new("", target)),
            Some(crate::_internal::model::role::RoleOverlay::Dropped)
        ) {
            return Some(false);
        }
        if !self.local.roles_known || !self.local.authenticated_role_known {
            return None;
        }
        if self.present_role(target).is_none() {
            return Some(false);
        }
        if self.local.authenticated_role == target {
            return Some(true);
        }
        Some(
            self.present_role(&self.local.authenticated_role)
                .is_some_and(|role| role.is_superuser),
        )
    }

    /// Validates that each privilege in `spec` is valid for a non-table `GRANT`/`REVOKE` target
    /// (for example, `USAGE`/`SELECT`/`UPDATE` on sequences, `EXECUTE` on routines, `CREATE`/`USAGE` on schemas).
    pub(super) fn validate_non_table_grant_privileges(
        spec: &crate::_internal::analysis::facts::PrivilegeSpec,
        target: &crate::_internal::analysis::mutations::ResolvedGrantTarget,
    ) -> Result<(), MutationResult> {
        use crate::_internal::analysis::facts::{PrivilegeFact, PrivilegeSpec};
        use crate::_internal::analysis::mutations::ResolvedGrantTarget;
        let PrivilegeSpec::List(list) = spec else {
            return Ok(());
        };
        let is_valid = |p: &PrivilegeFact| -> bool {
            if matches!(p, PrivilegeFact::All | PrivilegeFact::Unknown) {
                return true;
            }
            match target {
                ResolvedGrantTarget::Tables(_)
                | ResolvedGrantTarget::AllTablesInSchema(_)
                | ResolvedGrantTarget::Roles(_) => true,
                ResolvedGrantTarget::Sequences(_)
                | ResolvedGrantTarget::AllSequencesInSchema(_) => matches!(
                    p,
                    PrivilegeFact::Usage | PrivilegeFact::Select | PrivilegeFact::Update
                ),
                ResolvedGrantTarget::Functions(_)
                | ResolvedGrantTarget::Procedures(_)
                | ResolvedGrantTarget::Routines(_)
                | ResolvedGrantTarget::AllFunctionsInSchema(_)
                | ResolvedGrantTarget::AllProceduresInSchema(_)
                | ResolvedGrantTarget::AllRoutinesInSchema(_) => {
                    matches!(p, PrivilegeFact::Execute)
                }
                ResolvedGrantTarget::Schemas(_) => {
                    matches!(p, PrivilegeFact::Usage | PrivilegeFact::Create)
                }
                ResolvedGrantTarget::Databases(_) => matches!(
                    p,
                    PrivilegeFact::Create | PrivilegeFact::Connect | PrivilegeFact::Temporary
                ),
                ResolvedGrantTarget::Domains(_)
                | ResolvedGrantTarget::Types(_)
                | ResolvedGrantTarget::ForeignDataWrappers(_)
                | ResolvedGrantTarget::ForeignServers(_)
                | ResolvedGrantTarget::Languages(_) => matches!(p, PrivilegeFact::Usage),
                ResolvedGrantTarget::Tablespaces(_) => matches!(p, PrivilegeFact::Create),
                ResolvedGrantTarget::LargeObjects(_) => {
                    matches!(p, PrivilegeFact::Select | PrivilegeFact::Update)
                }
                ResolvedGrantTarget::Parameters(_) => {
                    matches!(p, PrivilegeFact::Set | PrivilegeFact::AlterSystem)
                }
                ResolvedGrantTarget::PropertyGraphs(_) => matches!(p, PrivilegeFact::Select),
            }
        };
        for priv_fact in list {
            if !is_valid(priv_fact) {
                return Err(MutationResult::conflict(format!(
                    "invalid privilege type {:?} for grant target",
                    priv_fact
                )));
            }
        }
        Ok(())
    }

    /// Validates column-level `GRANT`/`REVOKE` clauses (`SELECT (col)`, `INSERT (col)`, `UPDATE (col)`, `REFERENCES (col)`),
    /// ensuring the target is a relation and every named column exists.
    pub(super) fn validate_column_privileges(
        &mut self,
        column_privileges: &[(
            crate::_internal::analysis::facts::PrivilegeFact,
            Vec<String>,
        )],
        target: &crate::_internal::analysis::mutations::ResolvedGrantTarget,
    ) -> Result<(), MutationResult> {
        use crate::_internal::analysis::facts::PrivilegeFact;
        use crate::_internal::analysis::mutations::ResolvedGrantTarget;
        if column_privileges.is_empty() {
            return Ok(());
        }
        let ResolvedGrantTarget::Tables(ids) = target else {
            return Err(MutationResult::conflict(
                "column privileges are only valid on relations".to_string(),
            ));
        };
        for (priv_fact, cols) in column_privileges {
            if !matches!(
                priv_fact,
                PrivilegeFact::Select
                    | PrivilegeFact::Insert
                    | PrivilegeFact::Update
                    | PrivilegeFact::References
                    | PrivilegeFact::All
            ) {
                return Err(MutationResult::conflict(format!(
                    "invalid privilege type {:?} for column",
                    priv_fact
                )));
            }
            for id in ids {
                if let Some(RelationOverlay::Present(rel)) = self.local.relations.get(id) {
                    let columns_known = rel.columns_complete
                        && (!self.baseline_relation_is_known(id)
                            || !rel.columns.is_empty()
                            || rel.estimated_rows.is_some());
                    if columns_known {
                        for col in cols {
                            if !rel.has_column(col) {
                                return Err(MutationResult::conflict(format!(
                                    "column \"{}\" of relation \"{}\" does not exist",
                                    col, id
                                )));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Validates and applies `ALTER DEFAULT PRIVILEGES`, checking target roles, schemas, and object-kind privilege sets.
    pub(super) fn apply_alter_default_privileges(
        &mut self,
        adp: &crate::_internal::analysis::mutations::AlterDefaultPrivilegesMutation,
    ) -> MutationResult {
        use crate::_internal::analysis::facts::{
            AlterDefaultPrivilegesActionFact, DefaultPrivilegeTargetFact, PrivilegeFact,
            PrivilegeSpec,
        };
        if !adp.for_roles.is_empty()
            && let Err(result) = self.validate_role_facts(&adp.for_roles)
        {
            return result;
        }
        for schema in &adp.in_schemas {
            if let Err(result) = self.ensure_schema_target(schema) {
                return result;
            }
        }
        let (privileges, column_privileges, target, roles) = match &adp.action {
            AlterDefaultPrivilegesActionFact::Grant {
                privileges,
                column_privileges,
                target,
                grantees,
                ..
            } => (privileges, column_privileges, target, grantees),
            AlterDefaultPrivilegesActionFact::Revoke {
                privileges,
                column_privileges,
                target,
                revokees,
                ..
            } => (privileges, column_privileges, target, revokees),
        };
        if !column_privileges.is_empty() {
            return MutationResult::conflict(
                "column privileges cannot be set in ALTER DEFAULT PRIVILEGES".to_string(),
            );
        }
        if let Err(result) = self.validate_role_facts(roles) {
            return result;
        }
        if let PrivilegeSpec::List(list) = privileges {
            for p in list {
                if matches!(p, PrivilegeFact::All | PrivilegeFact::Unknown) {
                    continue;
                }
                let valid = match target {
                    DefaultPrivilegeTargetFact::Tables => matches!(
                        p,
                        PrivilegeFact::Select
                            | PrivilegeFact::Insert
                            | PrivilegeFact::Update
                            | PrivilegeFact::Delete
                            | PrivilegeFact::Truncate
                            | PrivilegeFact::References
                            | PrivilegeFact::Trigger
                            | PrivilegeFact::Maintain
                    ),
                    DefaultPrivilegeTargetFact::Sequences => matches!(
                        p,
                        PrivilegeFact::Usage | PrivilegeFact::Select | PrivilegeFact::Update
                    ),
                    DefaultPrivilegeTargetFact::Functions
                    | DefaultPrivilegeTargetFact::Routines => matches!(p, PrivilegeFact::Execute),
                    DefaultPrivilegeTargetFact::Types => matches!(p, PrivilegeFact::Usage),
                    DefaultPrivilegeTargetFact::Schemas => {
                        matches!(p, PrivilegeFact::Usage | PrivilegeFact::Create)
                    }
                    DefaultPrivilegeTargetFact::LargeObjects => {
                        matches!(p, PrivilegeFact::Select | PrivilegeFact::Update)
                    }
                };
                if !valid {
                    return MutationResult::conflict(format!(
                        "invalid privilege type {:?} for default privileges target",
                        p
                    ));
                }
            }
        }
        let objtype = match target {
            DefaultPrivilegeTargetFact::Tables => 'r',
            DefaultPrivilegeTargetFact::Sequences => 'S',
            DefaultPrivilegeTargetFact::Functions | DefaultPrivilegeTargetFact::Routines => 'f',
            DefaultPrivilegeTargetFact::Types => 'T',
            DefaultPrivilegeTargetFact::Schemas => 'n',
            DefaultPrivilegeTargetFact::LargeObjects => 'L',
        };
        let target_roles: Vec<String> = if adp.for_roles.is_empty() {
            vec![if self.local.current_role_known {
                self.local.current_role.clone()
            } else {
                "CURRENT_USER".to_string()
            }]
        } else {
            adp.for_roles
                .iter()
                .filter_map(|r| self.role_fact_identity(r).map(|(n, _)| n))
                .collect()
        };
        let schemas_opt: Vec<Option<String>> = if adp.in_schemas.is_empty() {
            vec![None]
        } else {
            adp.in_schemas.iter().cloned().map(Some).collect()
        };
        let priv_names: Vec<String> = match privileges {
            PrivilegeSpec::All => match objtype {
                'r' => {
                    let mut v = vec![
                        "SELECT".to_string(),
                        "INSERT".to_string(),
                        "UPDATE".to_string(),
                        "DELETE".to_string(),
                        "TRUNCATE".to_string(),
                        "REFERENCES".to_string(),
                        "TRIGGER".to_string(),
                    ];
                    if self.pg_version().num().is_some_and(|ver| ver >= 170_000) {
                        v.push("MAINTAIN".to_string());
                    }
                    v
                }
                'S' => vec![
                    "USAGE".to_string(),
                    "SELECT".to_string(),
                    "UPDATE".to_string(),
                ],
                'f' => vec!["EXECUTE".to_string()],
                'T' => vec!["USAGE".to_string()],
                'n' => vec!["USAGE".to_string(), "CREATE".to_string()],
                'L' => vec!["SELECT".to_string(), "UPDATE".to_string()],
                _ => vec!["ALL".to_string()],
            },
            PrivilegeSpec::List(list) => list
                .iter()
                .map(|p| format!("{p:?}").to_ascii_uppercase())
                .collect(),
        };
        let grantee_names: Vec<String> = roles
            .iter()
            .filter_map(|r| {
                self.role_fact_identity(r).map(|(n, _)| {
                    if n.eq_ignore_ascii_case("public") {
                        "PUBLIC".to_string()
                    } else {
                        n
                    }
                })
            })
            .collect();
        let grantor = if self.local.current_role_known {
            self.local.current_role.clone()
        } else {
            "CURRENT_USER".to_string()
        };
        self.snapshot_default_acls();
        match &adp.action {
            AlterDefaultPrivilegesActionFact::Grant {
                with_grant_option, ..
            } => {
                for role in &target_roles {
                    for schema in &schemas_opt {
                        for grantee in &grantee_names {
                            for priv_name in &priv_names {
                                if let Some(existing) =
                                    self.local.default_acls.iter_mut().find(|e| {
                                        e.role == *role
                                            && e.schema == *schema
                                            && e.objtype == objtype
                                            && e.grantee == *grantee
                                            && e.grantor == grantor
                                            && e.privilege == *priv_name
                                    })
                                {
                                    existing.is_grantable |= *with_grant_option;
                                } else {
                                    self.local.default_acls.push(
                                        crate::_internal::db::cache::DefaultAclCache {
                                            role: role.clone(),
                                            schema: schema.clone(),
                                            objtype,
                                            grantee: grantee.clone(),
                                            grantor: grantor.clone(),
                                            privilege: priv_name.clone(),
                                            is_grantable: *with_grant_option,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            AlterDefaultPrivilegesActionFact::Revoke {
                grant_option_only, ..
            } => {
                let matches_target = |entry: &crate::_internal::db::cache::DefaultAclCache| {
                    target_roles.contains(&entry.role)
                        && schemas_opt.contains(&entry.schema)
                        && entry.objtype == objtype
                        && grantee_names.contains(&entry.grantee)
                        && (matches!(privileges, PrivilegeSpec::All)
                            || priv_names.contains(&entry.privilege))
                };
                if *grant_option_only {
                    for entry in &mut self.local.default_acls {
                        if matches_target(entry) {
                            entry.is_grantable = false;
                        }
                    }
                } else {
                    self.local
                        .default_acls
                        .retain(|entry| !matches_target(entry));
                }
            }
        }
        MutationResult::Applied
    }

    /// Validates and applies `REASSIGN OWNED BY ... TO ...`, transferring ownership of all objects
    /// and default privileges owned by the source roles to the target role.
    pub(super) fn apply_reassign_owned(
        &mut self,
        reassign: &crate::_internal::analysis::mutations::ReassignOwnedMutation,
    ) -> MutationResult {
        let old_ids = match self.require_strict_roles(&reassign.old_roles) {
            Ok(ids) => ids,
            Err(result) => return result,
        };
        let new_ids = match self.require_strict_roles(std::slice::from_ref(&reassign.new_role)) {
            Ok(ids) => ids,
            Err(result) => return result,
        };
        let Some(new_owner) = new_ids.into_iter().next() else {
            return self.unresolved(EvidenceCode::UnresolvedReference);
        };
        let old_set: HashSet<ObjectId> = old_ids.into_iter().collect();

        let rel_ids: Vec<ObjectId> = self.local.relations.keys().cloned().collect();
        for id in rel_ids {
            let needs_update = matches!(
                self.local.relations.get(&id),
                Some(RelationOverlay::Present(rel))
                    if old_set.contains(&rel.owner)
                        || rel.extended_statistics.values().any(|s| s.owner.as_ref().is_some_and(|o| old_set.contains(o)))
            );
            if needs_update {
                self.snapshot_relation(&id);
                if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&id) {
                    if old_set.contains(&rel.owner) {
                        rel.owner = new_owner.clone();
                    }
                    for stat in rel.extended_statistics.values_mut() {
                        if stat.owner.as_ref().is_some_and(|o| old_set.contains(o)) {
                            stat.owner = Some(new_owner.clone());
                        }
                    }
                }
            }
        }

        let seq_ids: Vec<ObjectId> = self.local.sequences.keys().cloned().collect();
        for id in seq_ids {
            if matches!(
                self.local.sequences.get(&id),
                Some(SequenceOverlay::Present(seq)) if old_set.contains(&seq.owner)
            ) {
                self.snapshot_sequence(&id);
                if let Some(SequenceOverlay::Present(seq)) = self.local.sequences.get_mut(&id) {
                    seq.owner = new_owner.clone();
                }
            }
        }

        let func_ids: Vec<ObjectId> = self.local.functions.keys().cloned().collect();
        for id in func_ids {
            if matches!(
                self.local.functions.get(&id),
                Some(FunctionOverlay::Present(f)) if f.owner.as_ref().is_some_and(|o| old_set.contains(o))
            ) {
                self.snapshot_function(&id);
                if let Some(FunctionOverlay::Present(f)) = self.local.functions.get_mut(&id) {
                    f.owner = Some(new_owner.clone());
                }
            }
        }

        let type_ids: Vec<ObjectId> = self.local.types.keys().cloned().collect();
        for id in type_ids {
            if matches!(
                self.local.types.get(&id),
                Some(TypeOverlay::Present(t)) if old_set.contains(&t.owner)
            ) {
                self.snapshot_type(&id);
                if let Some(TypeOverlay::Present(t)) = self.local.types.get_mut(&id) {
                    t.owner = new_owner.clone();
                }
            }
        }

        let schema_names: Vec<String> = self.local.schemas.keys().cloned().collect();
        for name in schema_names {
            if matches!(
                self.local.schemas.get(&name),
                Some(SchemaOverlay::Present(s)) if old_set.contains(&s.owner)
            ) {
                self.snapshot_schema(&name);
                if let Some(SchemaOverlay::Present(s)) = self.local.schemas.get_mut(&name) {
                    s.owner = new_owner.clone();
                }
            }
        }

        let ext_names: Vec<String> = self.local.extensions.keys().cloned().collect();
        for name in ext_names {
            if matches!(
                self.local.extensions.get(&name),
                Some(crate::_internal::model::extension::ExtensionOverlay::Present(e)) if old_set.contains(&e.owner)
            ) {
                self.snapshot_extension(&name);
                if let Some(crate::_internal::model::extension::ExtensionOverlay::Present(e)) =
                    self.local.extensions.get_mut(&name)
                {
                    e.owner = new_owner.clone();
                }
            }
        }

        let pub_names: Vec<String> = self.local.publications.keys().cloned().collect();
        for name in pub_names {
            if matches!(
                self.local.publications.get(&name),
                Some(crate::_internal::model::replication::PublicationOverlay::Present(p))
                    if p.owner.as_deref().is_some_and(|o| old_set.contains(&ObjectId::new("", o)))
            ) {
                self.snapshot_publication(&name);
                if let Some(crate::_internal::model::replication::PublicationOverlay::Present(p)) =
                    self.local.publications.get_mut(&name)
                {
                    p.owner = Some(new_owner.name.clone());
                }
            }
        }

        let sub_names: Vec<String> = self.local.subscriptions.keys().cloned().collect();
        for name in sub_names {
            if matches!(
                self.local.subscriptions.get(&name),
                Some(crate::_internal::model::replication::SubscriptionOverlay::Present(s))
                    if s.owner.as_deref().is_some_and(|o| old_set.contains(&ObjectId::new("", o)))
            ) {
                self.snapshot_subscription(&name);
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(s)) =
                    self.local.subscriptions.get_mut(&name)
                {
                    s.owner = Some(new_owner.name.clone());
                }
            }
        }

        MutationResult::Applied
    }

    /// Validates and applies `DROP OWNED BY ... [CASCADE | RESTRICT]`, revoking privileges and dropping
    /// objects owned by the specified roles.
    pub(super) fn apply_drop_owned(
        &mut self,
        drop_owned: &crate::_internal::analysis::mutations::DropOwnedMutation,
    ) -> MutationResult {
        let role_ids = match self.require_strict_roles(&drop_owned.roles) {
            Ok(ids) => ids,
            Err(result) => return result,
        };
        let target_set: HashSet<ObjectId> = role_ids.into_iter().collect();

        let rel_ids: Vec<ObjectId> = self.local.relations.keys().cloned().collect();
        for id in rel_ids {
            let has_grants = matches!(
                self.local.relations.get(&id),
                Some(RelationOverlay::Present(rel))
                    if target_set.iter().any(|r| {
                        rel.privileges.grants.contains_key(r)
                            || rel.privileges.grant_options.contains_key(r)
                    }) || rel.privileges.grantors.iter().any(|((g, _), s)| {
                        target_set.contains(g) || s.iter().any(|src| target_set.contains(src))
                    }) || rel.privileges.grant_option_grantors.iter().any(|((g, _), s)| {
                        target_set.contains(g) || s.iter().any(|src| target_set.contains(src))
                    })
            );
            if has_grants {
                self.snapshot_relation(&id);
                if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(&id) {
                    for role_id in &target_set {
                        rel.privileges.grants.remove(role_id);
                        rel.privileges.grant_options.remove(role_id);
                    }
                    rel.privileges
                        .grantors
                        .retain(|(grantee, _), _| !target_set.contains(grantee));
                    rel.privileges
                        .grant_option_grantors
                        .retain(|(grantee, _), _| !target_set.contains(grantee));

                    let grantor_keys: Vec<_> = rel.privileges.grantors.keys().cloned().collect();
                    for key in grantor_keys {
                        let empty_after =
                            if let Some(sources) = rel.privileges.grantors.get_mut(&key) {
                                let had_target = sources.iter().any(|s| target_set.contains(s));
                                if had_target {
                                    sources.retain(|s| !target_set.contains(s));
                                    sources.is_empty()
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                        if empty_after {
                            rel.privileges.grantors.remove(&key);
                            if let Some(granted) = rel.privileges.grants.get_mut(&key.0) {
                                granted.remove(&key.1);
                            }
                            if let Some(opts) = rel.privileges.grant_options.get_mut(&key.0) {
                                opts.remove(&key.1);
                            }
                            rel.privileges.grant_option_grantors.remove(&key);
                        }
                    }

                    let option_keys: Vec<_> = rel
                        .privileges
                        .grant_option_grantors
                        .keys()
                        .cloned()
                        .collect();
                    for key in option_keys {
                        let empty_after = if let Some(sources) =
                            rel.privileges.grant_option_grantors.get_mut(&key)
                        {
                            let had_target = sources.iter().any(|s| target_set.contains(s));
                            if had_target {
                                sources.retain(|s| !target_set.contains(s));
                                sources.is_empty()
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if empty_after {
                            rel.privileges.grant_option_grantors.remove(&key);
                            if let Some(opts) = rel.privileges.grant_options.get_mut(&key.0) {
                                opts.remove(&key.1);
                            }
                        }
                    }
                }
            }
        }

        let owned_rels: Vec<ObjectId> = self
            .local
            .relations
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                RelationOverlay::Present(rel) if target_set.contains(&rel.owner) => {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        let owned_seqs: Vec<ObjectId> = self
            .local
            .sequences
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                SequenceOverlay::Present(seq) if target_set.contains(&seq.owner) => {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        let owned_funcs: Vec<ObjectId> = self
            .local
            .functions
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                FunctionOverlay::Present(f)
                    if f.owner.as_ref().is_some_and(|o| target_set.contains(o)) =>
                {
                    Some(id.clone())
                }
                _ => None,
            })
            .collect();
        let owned_types: Vec<ObjectId> = self
            .local
            .types
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                TypeOverlay::Present(t) if target_set.contains(&t.owner) => Some(id.clone()),
                _ => None,
            })
            .collect();

        // Mark all owned objects as co-dropped so intra-role dependencies do not
        // falsely block RESTRICT while external dependents still conflict.
        let saved_co_dropped = self.co_dropped_objects.clone();
        self.co_dropped_objects.extend(owned_rels.iter().cloned());
        self.co_dropped_objects.extend(owned_seqs.iter().cloned());
        self.co_dropped_objects.extend(owned_funcs.iter().cloned());
        self.co_dropped_objects.extend(owned_types.iter().cloned());

        let drop_result = (|| -> MutationResult {
            if !owned_rels.is_empty() {
                let res = self.apply_drop_relation_family(&owned_rels, drop_owned.cascade, "table");
                if !matches!(res, MutationResult::Applied | MutationResult::NoOp) {
                    return res;
                }
            }
            if !owned_funcs.is_empty() {
                let res = self.drop_routine_ids(&owned_funcs, drop_owned.cascade);
                if !matches!(res, MutationResult::Applied | MutationResult::NoOp) {
                    return res;
                }
            }
            let remaining_seqs: Vec<ObjectId> = owned_seqs
                .into_iter()
                .filter(|id| self.sequence_is_present(id))
                .collect();
            if !remaining_seqs.is_empty() {
                let res = self.apply_drop_sequence(
                    &crate::_internal::analysis::mutations::DropSequenceMutation {
                        ids: remaining_seqs,
                        if_exists: true,
                        cascade: drop_owned.cascade,
                    },
                );
                if !matches!(res, MutationResult::Applied | MutationResult::NoOp) {
                    return res;
                }
            }
            let remaining_types: Vec<ObjectId> = owned_types
                .into_iter()
                .filter(|id| self.type_is_present(id))
                .collect();
            if !remaining_types.is_empty() {
                let res = self.finish_type_drop(&remaining_types, drop_owned.cascade, "type");
                if !matches!(res, MutationResult::Applied | MutationResult::NoOp) {
                    return res;
                }
            }
            MutationResult::Applied
        })();
        self.co_dropped_objects = saved_co_dropped;
        if !matches!(drop_result, MutationResult::Applied | MutationResult::NoOp) {
            return drop_result;
        }

        let mut unknown_pub_owner = false;
        let owned_pubs: Vec<String> = self
            .local
            .publications
            .iter()
            .filter_map(|(name, overlay)| match overlay {
                crate::_internal::model::replication::PublicationOverlay::Present(p) => {
                    match &p.owner {
                        Some(owner) if target_set.contains(&ObjectId::new("", owner)) => {
                            Some(name.clone())
                        }
                        Some(_) => None,
                        None => {
                            unknown_pub_owner = true;
                            None
                        }
                    }
                }
                _ => None,
            })
            .collect();
        if !owned_pubs.is_empty() {
            for name in &owned_pubs {
                self.snapshot_publication(name);
                self.local.publications.insert(
                    name.clone(),
                    crate::_internal::model::replication::PublicationOverlay::Dropped,
                );
            }
            self.snapshot_graph_full();
            self.local.graph.retain_edges(|edge| {
                !matches!(
                    &edge.kind,
                    DependencyKind::PublicationIncludes { publication_name }
                        if owned_pubs.contains(publication_name)
                )
            });
        }
        if unknown_pub_owner
            || (self.baseline_is_available()
                && !self.baseline_has_coverage(
                    crate::_internal::db::cache::CatalogFamily::Publications,
                ))
        {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }

        let owned_schemas: Vec<String> = self
            .local
            .schemas
            .iter()
            .filter_map(|(name, overlay)| match overlay {
                SchemaOverlay::Present(s) if target_set.contains(&s.owner) => Some(name.clone()),
                _ => None,
            })
            .collect();
        if !owned_schemas.is_empty() {
            let res = self.apply_drop_schema(
                &crate::_internal::analysis::mutations::DropSchemaMutation {
                    names: owned_schemas,
                    if_exists: false,
                    cascade: drop_owned.cascade,
                },
            );
            if !matches!(res, MutationResult::Applied | MutationResult::NoOp) {
                return res;
            }
        }

        MutationResult::Applied
    }
}

impl AnalysisState {
    pub(super) fn apply_grant_to_relation(
        &mut self,
        id: &ObjectId,
        privileges: &HashSet<Privilege>,
        grantees: &[ObjectId],
        with_grant_option: bool,
        grantor: Option<ObjectId>,
    ) {
        self.snapshot_relation(id);
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(id) {
            for grantee in grantees {
                if with_grant_option {
                    rel.privileges.grant_from(
                        grantee.clone(),
                        privileges.clone(),
                        grantor.clone(),
                        true,
                    );
                } else {
                    rel.privileges.grant_from(
                        grantee.clone(),
                        privileges.clone(),
                        grantor.clone(),
                        false,
                    );
                }
            }
        }
    }

    pub(super) fn apply_revoke_to_relation(
        &mut self,
        id: &ObjectId,
        privileges: &HashSet<Privilege>,
        revokees: &[ObjectId],
        grant_option_only: bool,
        grantor: Option<&ObjectId>,
        cascade: bool,
    ) {
        self.snapshot_relation(id);
        if let Some(RelationOverlay::Present(rel)) = self.local.relations.get_mut(id) {
            for revokee in revokees {
                if grant_option_only {
                    rel.privileges
                        .revoke_grant_option_from(revokee, privileges, grantor);
                } else {
                    rel.privileges
                        .revoke_from_cascade(revokee, privileges, grantor, cascade);
                }
            }
        }
    }
}
