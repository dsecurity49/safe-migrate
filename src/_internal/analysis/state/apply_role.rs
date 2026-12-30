//! State transitions for roles (`CREATE/ALTER/DROP ROLE`, `SET ROLE`, `SET SESSION AUTHORIZATION`)
//! and object privilege statements (`GRANT` and `REVOKE`).
//!
//! Enforces role membership loop detection, PostgreSQL 16+ `WITH ADMIN/INHERIT/SET` grant options,
//! grantor chain revocation (`GRANT OPTION FOR` / `CASCADE`), and object-existence checks on `GRANT`/`REVOKE`.

use super::{AnalysisState, MutationResult, ObjectLookup};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::facts::{PrivilegeFact, RoleFact, RoleMembershipOptionFact};
use crate::_internal::analysis::mutations::{
    AlterRoleMutation, CreateRoleMutation, DropRoleMutation, GrantMutation, ResolvedGrantTarget,
    RevokeMutation,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::relation::Privilege;
use crate::_internal::model::role::{RoleOverlay, RoleState};
use std::collections::{HashMap, HashSet};

type RoleLookup = ObjectLookup;

impl AnalysisState {
    fn role_lookup(&self, id: &ObjectId) -> RoleLookup {
        match self.local.roles.get(id) {
            Some(RoleOverlay::Present(_)) => RoleLookup::Present,
            Some(RoleOverlay::Dropped) => RoleLookup::Tombstone,
            None if self.local.roles_known => RoleLookup::AuthoritativelyAbsent,
            None => RoleLookup::Unknown,
        }
    }

    /// Validates and applies `CREATE ROLE`/`USER`/`GROUP`, checking initial membership clauses (`IN ROLE`, `ROLE`, `ADMIN`).
    pub(super) fn apply_create_role(&mut self, role: &CreateRoleMutation) -> MutationResult {
        if role.connection_limit.is_some_and(|limit| limit < -1) {
            return MutationResult::conflict(
                "invalid connection limit: must be -1 or greater".to_string(),
            );
        }
        let role_id = ObjectId::new("", &role.name);
        match self.role_lookup(&role_id) {
            RoleLookup::Present => {
                return MutationResult::conflict(format!("role '{}' already exists", role.name));
            }
            RoleLookup::Unknown => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {}
            RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
        }
        let in_roles = match self.require_strict_roles(&role.in_roles) {
            Ok(ids) => ids,
            Err(result) => return result,
        };
        let role_members = match self.require_strict_roles(&role.role_members) {
            Ok(ids) => ids,
            Err(result) => return result,
        };
        let admin_members = match self.require_strict_roles(&role.admin_members) {
            Ok(ids) => ids,
            Err(result) => return result,
        };

        self.snapshot_role(&role_id);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        self.local.roles.insert(
            role_id.clone(),
            RoleOverlay::Present(RoleState {
                id: role_id.clone(),
                can_login: role.can_login,
                is_superuser: role.is_superuser,
                inherits: role.inherits,
                member_of: Vec::new(),
                can_administer_membership: Vec::new(),
                can_inherit_from: Vec::new(),
                can_set_role_to: Vec::new(),
            }),
        );

        let new_role_fact = RoleFact::Named {
            name: role.name.clone(),
            via_legacy_group_syntax: false,
        };
        if !in_roles.is_empty() {
            let parent_names = in_roles
                .into_iter()
                .map(|r| ObjectId::new("", r.name))
                .collect();
            let grant = GrantMutation {
                privileges: crate::_internal::analysis::facts::PrivilegeSpec::List(Vec::new()),
                column_privileges: Vec::new(),
                target: ResolvedGrantTarget::Roles(parent_names),
                grantees: vec![new_role_fact.clone()],
                with_grant_option: false,
                role_options: Vec::new(),
                granted_by: None,
            };
            let res = self.apply_grant(&grant);
            if !matches!(res, MutationResult::Applied) {
                return res;
            }
        }
        if !role_members.is_empty() {
            let grant = GrantMutation {
                privileges: crate::_internal::analysis::facts::PrivilegeSpec::List(Vec::new()),
                column_privileges: Vec::new(),
                target: ResolvedGrantTarget::Roles(vec![role_id.clone()]),
                grantees: role.role_members.clone(),
                with_grant_option: false,
                role_options: Vec::new(),
                granted_by: None,
            };
            let res = self.apply_grant(&grant);
            if !matches!(res, MutationResult::Applied) {
                return res;
            }
        }
        if !admin_members.is_empty() {
            let grant = GrantMutation {
                privileges: crate::_internal::analysis::facts::PrivilegeSpec::List(Vec::new()),
                column_privileges: Vec::new(),
                target: ResolvedGrantTarget::Roles(vec![role_id]),
                grantees: role.admin_members.clone(),
                with_grant_option: false,
                role_options: vec![RoleMembershipOptionFact::Admin(true)],
                granted_by: None,
            };
            let res = self.apply_grant(&grant);
            if !matches!(res, MutationResult::Applied) {
                return res;
            }
        }
        MutationResult::Applied
    }

    /// Validates and applies `ALTER ROLE`/`USER`/`GROUP` (attributes, rename, `SET/RESET` GUC config, or group membership).
    pub(super) fn apply_alter_role(&mut self, role: &AlterRoleMutation) -> MutationResult {
        if role.connection_limit.is_some_and(|limit| limit < -1) {
            return MutationResult::conflict(
                "invalid connection limit: must be -1 or greater".to_string(),
            );
        }
        if role.is_all_roles {
            return MutationResult::Applied;
        }
        let Some(role_id) = Self::resolve_role_name(
            &role.name,
            &self.local.current_role,
            &self.local.session_role,
        ) else {
            return self.unresolved(EvidenceCode::UnresolvedReference);
        };
        match self.role_lookup(&role_id) {
            RoleLookup::Present => {}
            RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!("role '{}' does not exist", role_id.name));
            }
            RoleLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
        }
        if let Some(new_name) = &role.rename_to {
            return self.apply_rename_role(&role_id, new_name);
        }
        if let Some(membership) = &role.group_membership {
            match membership {
                crate::_internal::analysis::facts::AlterGroupMembershipActionFact::AddUsers(
                    users,
                ) => {
                    if let Err(result) = self.require_strict_roles(users) {
                        return result;
                    }
                    let grant = GrantMutation {
                        privileges: crate::_internal::analysis::facts::PrivilegeSpec::List(
                            Vec::new(),
                        ),
                        column_privileges: Vec::new(),
                        target: ResolvedGrantTarget::Roles(vec![role_id]),
                        grantees: users.clone(),
                        with_grant_option: false,
                        role_options: Vec::new(),
                        granted_by: None,
                    };
                    return self.apply_grant(&grant);
                }
                crate::_internal::analysis::facts::AlterGroupMembershipActionFact::DropUsers(
                    users,
                ) => {
                    if let Err(result) = self.require_strict_roles(users) {
                        return result;
                    }
                    let revoke = RevokeMutation {
                        grant_option_only: false,
                        role_option: None,
                        privileges: crate::_internal::analysis::facts::PrivilegeSpec::List(
                            Vec::new(),
                        ),
                        column_privileges: Vec::new(),
                        target: ResolvedGrantTarget::Roles(vec![role_id]),
                        revokees: users.clone(),
                        granted_by: None,
                        cascade: false,
                    };
                    return self.apply_revoke(&revoke);
                }
            }
        }
        self.snapshot_role(&role_id);
        if let Some(RoleOverlay::Present(current)) = self.local.roles.get_mut(&role_id) {
            if let Some(inherits) = role.inherits {
                current.inherits = inherits;
            }
            if let Some(can_login) = role.can_login {
                current.can_login = can_login;
            }
            if let Some(is_superuser) = role.is_superuser {
                current.is_superuser = is_superuser;
            }
        }
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        MutationResult::Applied
    }

    /// Rename a role in place, rewriting membership and grantor references,
    /// tombstoning the old name, and advancing the generation counter.
    fn apply_rename_role(&mut self, old_id: &ObjectId, new_name: &str) -> MutationResult {
        let new_id = ObjectId::new("", new_name);
        match self.role_lookup(&new_id) {
            RoleLookup::Present => {
                return MutationResult::conflict(format!("role '{new_name}' already exists"));
            }
            RoleLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {}
            RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
        }

        self.snapshot_role(old_id);
        self.snapshot_role(&new_id);
        self.snapshot_role_context();
        self.snapshot_role_membership_grantors();

        let referencing_roles: Vec<ObjectId> = self
            .local
            .roles
            .iter()
            .filter_map(|(id, overlay)| match overlay {
                RoleOverlay::Present(role) if role_references(role, old_id) => Some(id.clone()),
                _ => None,
            })
            .filter(|id| id != old_id && id != &new_id)
            .collect();
        for id in &referencing_roles {
            self.snapshot_role(id);
        }

        let Some(RoleOverlay::Present(mut renamed)) = self.local.roles.remove(old_id) else {
            unreachable!("role presence checked before rename");
        };
        renamed.id = new_id.clone();
        self.local
            .roles
            .insert(new_id.clone(), RoleOverlay::Present(renamed));
        self.local
            .roles
            .insert(old_id.clone(), RoleOverlay::Dropped);

        let role_ids: Vec<ObjectId> = self.local.roles.keys().cloned().collect();
        for id in role_ids {
            let Some(RoleOverlay::Present(member)) = self.local.roles.get_mut(&id) else {
                continue;
            };
            replace_role_reference(&mut member.member_of, old_id, &new_id);
            replace_role_reference(&mut member.can_administer_membership, old_id, &new_id);
            replace_role_reference(&mut member.can_inherit_from, old_id, &new_id);
            replace_role_reference(&mut member.can_set_role_to, old_id, &new_id);
        }
        for grantor in &mut self.local.role_membership_grantors {
            replace_role_id(&mut grantor.member, old_id, &new_id);
            replace_role_id(&mut grantor.role, old_id, &new_id);
            replace_role_id(&mut grantor.grantor, old_id, &new_id);
        }

        rename_role_context(self, old_id, &new_id);
        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        MutationResult::Applied
    }

    /// Returns `true` if `role_id` owns any schema, relation, sequence, routine, type, extension,
    /// publication, subscription, or default privilege entry, or holds granted privileges.
    fn role_has_dependent_objects(&self, role_id: &ObjectId) -> bool {
        use crate::_internal::model::{
            extension::ExtensionOverlay,
            function::FunctionOverlay,
            relation::RelationOverlay,
            replication::{PublicationOverlay, SubscriptionOverlay},
            schema::SchemaOverlay,
            sequence::SequenceOverlay,
            types::TypeOverlay,
        };
        self.local.relations.values().any(|overlay| {
            matches!(
                overlay,
                RelationOverlay::Present(rel)
                    if &rel.owner == role_id
                        || rel
                            .privileges
                            .grants
                            .get(role_id)
                            .is_some_and(|set| !set.is_empty())
                        || rel
                            .extended_statistics
                            .values()
                            .any(|s| s.owner.as_ref() == Some(role_id))
            )
        }) || self.local.functions.values().any(|overlay| {
            matches!(
                overlay,
                FunctionOverlay::Present(func) if func.owner.as_ref() == Some(role_id)
            )
        }) || self.local.types.values().any(|overlay| {
            matches!(overlay, TypeOverlay::Present(ty) if &ty.owner == role_id)
        }) || self.local.sequences.values().any(|overlay| {
            matches!(overlay, SequenceOverlay::Present(seq) if &seq.owner == role_id)
        }) || self.local.schemas.values().any(|overlay| {
            matches!(overlay, SchemaOverlay::Present(schema) if &schema.owner == role_id)
        }) || self.local.extensions.values().any(|overlay| {
            matches!(overlay, ExtensionOverlay::Present(ext) if &ext.owner == role_id)
        }) || self.local.publications.values().any(|overlay| {
            matches!(
                overlay,
                PublicationOverlay::Present(pub_state)
                    if pub_state.owner.as_deref() == Some(role_id.name.as_str())
            )
        }) || self.local.subscriptions.values().any(|overlay| {
            matches!(
                overlay,
                SubscriptionOverlay::Present(sub_state)
                    if sub_state.owner.as_deref() == Some(role_id.name.as_str())
            )
        }) || self
            .local
            .foreign_data_wrappers
            .values()
            .any(|fdw| fdw.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .foreign_servers
                .values()
                .any(|srv| srv.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .event_triggers
                .values()
                .any(|et| et.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .tablespaces
                .values()
                .any(|ts| ts.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .languages
                .values()
                .any(|lang| lang.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .operators
                .values()
                .any(|op| op.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .opfamilies
                .values()
                .any(|opf| opf.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .conversions
                .values()
                .any(|conv| conv.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .ts_dicts
                .values()
                .any(|d| d.owner.as_deref() == Some(role_id.name.as_str()))
            || self
                .local
                .ts_configs
                .values()
                .any(|c| c.owner.as_deref() == Some(role_id.name.as_str()))
            || self.local.default_acls.iter().any(|acl| {
                acl.role == role_id.name
                    || acl.grantee == role_id.name
                    || acl.grantor == role_id.name
            })
            || self
                .local
                .user_mappings
                .iter()
                .any(|(user, _)| user == &role_id.name)
            || self
                .local
                .schema_privileges
                .values()
                .chain(self.local.function_privileges.values())
                .chain(self.local.type_privileges.values())
                .chain(self.local.sequence_privileges.values())
                .any(|matrix| {
                    matrix
                        .grants
                        .get(role_id)
                        .is_some_and(|set| !set.is_empty())
                })
    }

    /// Validates and applies `DROP ROLE`, refusing to drop the active session/current user or any role
    /// that still owns objects or holds privileges.
    pub(super) fn apply_drop_role(&mut self, role: &DropRoleMutation) -> MutationResult {
        let mut present_roles = Vec::new();
        for name in &role.names {
            if let Some(role_id) = Self::resolve_role_name(
                &RoleFact::Named {
                    name: name.clone(),
                    via_legacy_group_syntax: false,
                },
                &self.local.current_role,
                &self.local.session_role,
            ) {
                match self.role_lookup(&role_id) {
                    RoleLookup::Present => present_roles.push(role_id),
                    RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent if role.if_exists => {
                        continue;
                    }
                    RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {
                        return MutationResult::conflict(format!("role '{}' does not exist", name));
                    }
                    RoleLookup::Unknown => {
                        return self.unresolved(EvidenceCode::UnknownObjectState);
                    }
                    RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
                }
            }
        }
        for role_id in &present_roles {
            if (self.local.current_role_known && role_id.name == self.local.current_role)
                || (self.local.session_role_known && role_id.name == self.local.session_role)
            {
                return MutationResult::conflict(format!(
                    "current user \"{}\" cannot be dropped",
                    role_id.name
                ));
            }
            if self.role_has_dependent_objects(role_id) {
                return MutationResult::conflict(format!(
                    "role \"{}\" cannot be dropped because some objects depend on it",
                    role_id.name
                ));
            }
        }
        let had_present_roles = !present_roles.is_empty();
        for role_id in present_roles {
            self.snapshot_role(&role_id);
            self.local.roles.insert(role_id, RoleOverlay::Dropped);
        }
        // DROP ROLE can fail because a role owns objects or has
        // memberships/privileges. Those dependencies are not represented
        // completely in RoleState, so still taint when a catalog-backed
        // role list is available, while preserving the dropped tombstones
        // for downstream statements such as SET ROLE.
        if self.local.roles_known && had_present_roles {
            return self.unresolved(EvidenceCode::UnmodeledState);
        }
        MutationResult::Applied
    }

    fn validate_object_grantor(
        &mut self,
        explicit: bool,
        grantor: Option<&ObjectId>,
    ) -> Result<(), MutationResult> {
        if !explicit {
            return Ok(());
        }
        match (grantor, self.local.current_role_known) {
            (Some(grantor), true)
                if !self.role_inherits_privileges_of(&self.local.current_role, &grantor.name) =>
            {
                Err(MutationResult::conflict(format!(
                    "role '{}' cannot grant privileges as '{}'",
                    self.local.current_role, grantor.name
                )))
            }
            (Some(_), false) | (None, _) => {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
                Ok(())
            }
            (Some(_), true) => Ok(()),
        }
    }

    fn role_inherits_privileges_of(&self, member_name: &str, target_name: &str) -> bool {
        if member_name == target_name {
            return true;
        }
        if self
            .present_role(member_name)
            .is_some_and(|r| r.is_superuser)
        {
            return true;
        }
        let mut queue = std::collections::VecDeque::from([member_name.to_string()]);
        let mut visited = HashSet::new();
        while let Some(curr) = queue.pop_front() {
            if !visited.insert(curr.clone()) {
                continue;
            }
            let Some(role) = self.present_role(&curr) else {
                continue;
            };
            // On PostgreSQL < 16, NOINHERIT on a role blocks automatic privilege inheritance
            // across all its memberships.
            if self.pg_version().conservative_num() < 160_000 && !role.inherits {
                continue;
            }
            for parent in &role.can_inherit_from {
                if parent.name == target_name {
                    return true;
                }
                queue.push_back(parent.name.clone());
            }
        }
        false
    }

    /// Remove memberships delegated by roles whose ADMIN authority was
    /// withdrawn. PostgreSQL records one grantor per membership; the queue
    /// makes the dependency propagation transitive while each edge is removed
    /// exactly once.
    fn cascade_role_memberships(&mut self, initial_grantors: &[ObjectId]) {
        let mut pending = initial_grantors.to_vec();
        let mut visited = HashSet::new();
        let mut removals = Vec::new();
        while let Some(grantor) = pending.pop() {
            if !visited.insert(grantor.clone()) {
                continue;
            }
            for provenance in &self.local.role_membership_grantors {
                if provenance.grantor == grantor
                    && self
                        .local
                        .roles
                        .get(&provenance.member)
                        .is_some_and(|overlay| {
                            matches!(overlay, RoleOverlay::Present(role) if role
                                .member_of
                                .contains(&provenance.role))
                        })
                {
                    let edge = (provenance.member.clone(), provenance.role.clone());
                    if !removals.contains(&edge) {
                        removals.push(edge.clone());
                        pending.push(edge.0);
                    }
                }
            }
        }
        if removals.is_empty() {
            return;
        }
        self.snapshot_role_membership_grantors();
        for (member, role_id) in removals {
            self.snapshot_role(&member);
            if let Some(RoleOverlay::Present(role)) = self.local.roles.get_mut(&member) {
                role.member_of.retain(|role| role != &role_id);
                role.can_administer_membership
                    .retain(|role| role != &role_id);
                role.can_inherit_from.retain(|role| role != &role_id);
                role.can_set_role_to.retain(|role| role != &role_id);
            }
            self.local
                .role_membership_grantors
                .retain(|provenance| provenance.member != member || provenance.role != role_id);
        }
    }

    /// Remove memberships granted by roles whose ADMIN authority was
    /// withdrawn, mirroring PostgreSQL's `plan_recursive_revoke`: a revoked
    /// record only triggers cascade when it carried the ADMIN option and the
    /// affected member would no longer hold ADMIN through any other record
    /// for the same parent role.  Each removal can free the next grantor, so
    /// the queue makes the propagation transitive.  Operates exclusively on
    /// per-grantor records (the PostgreSQL 16+ model).
    fn cascade_memberships_granted_by(&mut self, initial_grantors: &[ObjectId]) {
        let mut pending = initial_grantors.to_vec();
        let mut visited = HashSet::new();
        let mut removals: Vec<(ObjectId, ObjectId, ObjectId)> = Vec::new();
        while let Some(grantor) = pending.pop() {
            if !visited.insert(grantor.clone()) {
                continue;
            }
            let indices: Vec<usize> = self
                .local
                .role_membership_grantors
                .iter()
                .enumerate()
                .filter_map(|(index, record)| (record.grantor == grantor).then_some(index))
                .collect();
            for index in indices {
                let record = self.local.role_membership_grantors[index].clone();
                // The member loses ADMIN for this parent role unless another
                // record, untouched so far, still provides it.
                if !self.membership_admin_from_other_record(
                    &record.member,
                    &record.role,
                    Some(index),
                ) {
                    removals.push((
                        record.member.clone(),
                        record.role.clone(),
                        record.grantor.clone(),
                    ));
                    if record.admin {
                        pending.push(record.member.clone());
                    }
                }
            }
        }
        if removals.is_empty() {
            return;
        }
        self.snapshot_role_membership_grantors();
        for (member, role_id, grantor) in removals {
            self.snapshot_role(&member);
            self.local.role_membership_grantors.retain(|record| {
                record.member != member || record.role != role_id || record.grantor != grantor
            });
            self.reconcile_membership_projection(&member);
        }
    }

    /// Record a GRANT on the modeled objects. Incomplete catalog coverage taints
    /// the result rather than inventing a denial.
    pub(super) fn apply_grant(&mut self, grant: &GrantMutation) -> MutationResult {
        let pg_version = self.pg_version().conservative_num();
        if let Err(result) = self.validate_grant_targets(&grant.target) {
            return result;
        }
        let grantees = match self.validate_role_facts(&grant.grantees) {
            Ok(roles) => roles,
            Err(result) => return result,
        };
        if let Some(granted_by) = grant.granted_by.as_ref()
            && let Err(result) = self.validate_role_facts(std::slice::from_ref(granted_by))
        {
            return result;
        }
        if grant.with_grant_option {
            // The matrix records the effective privilege and the local grant
            // option, but not the complete PostgreSQL authorization chain.
            // Preserve the useful state while keeping the result cautious.
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        if let Err(result) =
            self.validate_column_privileges(&grant.column_privileges, &grant.target)
        {
            return result;
        }
        if let Err(result) =
            Self::validate_non_table_grant_privileges(&grant.privileges, &grant.target)
        {
            return result;
        }
        let privileges = match self.resolve_grant_privileges(&grant.privileges) {
            Ok(privileges) => privileges,
            Err(result) => return result,
        };
        let mut auth_privileges = privileges.clone();
        for (p_fact, _) in &grant.column_privileges {
            match p_fact {
                PrivilegeFact::Select => {
                    auth_privileges.insert(Privilege::Select);
                }
                PrivilegeFact::Insert => {
                    auth_privileges.insert(Privilege::Insert);
                }
                PrivilegeFact::Update => {
                    auth_privileges.insert(Privilege::Update);
                }
                PrivilegeFact::References => {
                    auth_privileges.insert(Privilege::References);
                }
                PrivilegeFact::All => {
                    auth_privileges.extend([
                        Privilege::Select,
                        Privilege::Insert,
                        Privilege::Update,
                        Privilege::References,
                    ]);
                }
                _ => {}
            }
        }
        match &grant.target {
            ResolvedGrantTarget::Tables(ids) => {
                let grantor = self.grantor_identity(grant.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(grant.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                for id in ids {
                    let authorization =
                        self.local
                            .relations
                            .get(id)
                            .and_then(|overlay| match overlay {
                                crate::_internal::model::relation::RelationOverlay::Present(
                                    relation,
                                ) => self.authorize_relation_grant(
                                    relation,
                                    &auth_privileges,
                                    grantor.as_ref(),
                                ),
                                crate::_internal::model::relation::RelationOverlay::Dropped => {
                                    Some(false)
                                }
                            });
                    match authorization {
                        Some(true) => {}
                        Some(false) => {
                            return MutationResult::conflict(format!(
                                "role '{}' lacks grant option on relation '{}'",
                                grantor
                                    .as_ref()
                                    .map_or_else(|| "unknown".to_string(), |r| r.name.clone()),
                                id
                            ));
                        }
                        None if grantor.is_some() => self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        ),
                        None => {}
                    }
                    if !privileges.is_empty() {
                        self.apply_grant_to_relation(
                            id,
                            &privileges,
                            &grantees,
                            grant.with_grant_option,
                            grantor.clone(),
                        );
                    }
                }
                if !grant.column_privileges.is_empty() {
                    self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
                }
            }
            ResolvedGrantTarget::AllTablesInSchema(schemas) => {
                let grantor = self.grantor_identity(grant.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(grant.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                // The cache does not retain every PostgreSQL relation kind
                // eligible for ALL TABLES IN SCHEMA. Apply the modeled subset
                // but do not claim that the resulting privilege matrix is
                // complete.
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
                let target_ids: Vec<ObjectId> = self
                    .local
                    .relations
                    .iter()
                    .filter_map(|(id, overlay)| {
                        (schemas.contains(&id.schema)
                            && matches!(
                                overlay,
                                crate::_internal::model::relation::RelationOverlay::Present(_)
                            ))
                        .then_some(id.clone())
                    })
                    .collect();
                for id in &target_ids {
                    self.apply_grant_to_relation(
                        id,
                        &privileges,
                        &grantees,
                        grant.with_grant_option,
                        grantor.clone(),
                    );
                }
            }
            ResolvedGrantTarget::Roles(parents) => {
                if grant
                    .role_options
                    .iter()
                    .any(|option| !matches!(option, RoleMembershipOptionFact::Admin(true)))
                {
                    match self.pg_version().num() {
                        Some(version) if version < 160_000 => {
                            return MutationResult::conflict(
                                "per-membership TRUE/FALSE options require PostgreSQL 16+"
                                    .to_string(),
                            );
                        }
                        Some(_) => {}
                        None => {
                            // An unknown version cannot prove a rejection.
                            return self.unresolved(EvidenceCode::UnsupportedSemantics);
                        }
                    }
                }
                // PostgreSQL 16+ attributes implicit superuser role grants to
                // the bootstrap superuser, unlike object privileges.
                let grantor = self.role_membership_grantor(grant.granted_by.as_ref());
                if let Some(grantor) = grantor.as_ref() {
                    if self.local.roles_known {
                        let can_administer = if grant.granted_by.is_some() {
                            self.present_role(&grantor.name)
                                .is_some_and(|role| {
                                    role.is_superuser
                                        || parents.iter().all(|parent| {
                                            role.can_administer_membership.contains(parent)
                                        })
                                })
                                .then_some(true)
                        } else {
                            parents.iter().try_fold(true, |allowed, parent| {
                                self.has_admin_privileges_on_role(grantor, parent)
                                    .map(|has_admin| allowed && has_admin)
                            })
                        };
                        match can_administer {
                            Some(true) => {}
                            Some(false) => {
                                return MutationResult::conflict(format!(
                                    "role '{}' lacks ADMIN OPTION for the granted membership",
                                    grantor.name
                                ));
                            }
                            None => self.taint(
                                EvidenceCode::CatalogCoverageIncomplete,
                                EvidenceScope::Chain,
                            ),
                        }
                    } else {
                        self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        );
                    }
                } else if grant.granted_by.is_some() || self.local.current_role_known {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
                let mut explicit_admin = None;
                let mut explicit_inherit = None;
                let mut explicit_set = None;
                for option in &grant.role_options {
                    let slot = match option {
                        RoleMembershipOptionFact::Admin(_) => &mut explicit_admin,
                        RoleMembershipOptionFact::Inherit(_) => &mut explicit_inherit,
                        RoleMembershipOptionFact::Set(_) => &mut explicit_set,
                    };
                    if slot
                        .replace(match option {
                            RoleMembershipOptionFact::Admin(value)
                            | RoleMembershipOptionFact::Inherit(value)
                            | RoleMembershipOptionFact::Set(value) => *value,
                        })
                        .is_some()
                    {
                        return self.unresolved(EvidenceCode::UnmodeledState);
                    }
                }
                if grant.role_options.is_empty() && grant.with_grant_option {
                    return self.unresolved(EvidenceCode::UnmodeledState);
                }
                if grantees.iter().any(|member| member.name == "public") {
                    return self.unresolved(EvidenceCode::UnmodeledState);
                }
                // PostgreSQL rejects membership cycles. Validate the whole
                // batch against a proposed adjacency map before taking any
                // snapshots, so a later cyclic pair cannot partially apply
                // earlier grants in the same statement.
                let mut memberships: HashMap<ObjectId, Vec<ObjectId>> = self
                    .local
                    .roles
                    .iter()
                    .filter_map(|(id, overlay)| match overlay {
                        RoleOverlay::Present(role) => Some((id.clone(), role.member_of.clone())),
                        RoleOverlay::Dropped => None,
                    })
                    .collect();
                for member in &grantees {
                    for parent in parents {
                        let mut pending = vec![parent.clone()];
                        let mut visited = HashSet::new();
                        while let Some(role_id) = pending.pop() {
                            if role_id == *member {
                                return MutationResult::conflict(format!(
                                    "role membership '{}' in '{}' would create a cycle",
                                    member.name, parent
                                ));
                            }
                            if !visited.insert(role_id.clone()) {
                                continue;
                            }
                            if let Some(next) = memberships.get(&role_id) {
                                pending.extend(next.iter().cloned());
                            }
                        }
                        memberships
                            .entry(member.clone())
                            .or_default()
                            .push(parent.clone());
                    }
                }
                let record_mode = grantor.is_some() && self.local.role_membership_grantors_complete;
                let pg16_or_later = self.pg_version().satisfies(|version| version >= 160_000);
                let mut touched = HashSet::new();
                if let Some(grantor) = grantor.as_ref() {
                    self.snapshot_role_membership_grantors();
                    for member in &grantees {
                        touched.insert(member.clone());
                        for parent in parents {
                            if record_mode {
                                // Record-based application: one row per
                                // (member, role, grantor) triple, mirroring
                                // AddRoleMems. Role vectors are rebuilt by
                                // `reconcile_membership_projection` after the
                                // record set is finalized, so the undo
                                // snapshot taken in the touched loop is
                                // unaffected by intermediate mutations.
                                match self.membership_record_index(member, parent, grantor) {
                                    Some(index) => {
                                        let record =
                                            &mut self.local.role_membership_grantors[index];
                                        if let Some(admin) = explicit_admin {
                                            record.admin = admin;
                                        }
                                        if let Some(inherit) = explicit_inherit
                                            && pg16_or_later
                                        {
                                            record.inherit = inherit;
                                        }
                                        if let Some(set) = explicit_set {
                                            record.set = set;
                                        }
                                    }
                                    None => {
                                        let member_inherits = self
                                            .local
                                            .roles
                                            .get(member)
                                            .and_then(|overlay| match overlay {
                                                RoleOverlay::Present(role) => Some(role.inherits),
                                                RoleOverlay::Dropped => None,
                                            })
                                            .unwrap_or(true);
                                        // A new tuple inherits the member
                                        // role's INHERIT attribute by default;
                                        // an existing tuple is only updated
                                        // when an option was specified.
                                        let default_inherit = if self
                                            .pg_version()
                                            .satisfies(|version| version >= 160_000)
                                        {
                                            member_inherits
                                        } else {
                                            // Pre-16: every edge is implicitly
                                            // inheritable.
                                            true
                                        };
                                        self.local.role_membership_grantors.push(
                                            crate::_internal::model::role::RoleMembershipGrantor {
                                                member: member.clone(),
                                                role: parent.clone(),
                                                grantor: grantor.clone(),
                                                admin: explicit_admin.unwrap_or(false),
                                                inherit: explicit_inherit
                                                    .unwrap_or(default_inherit),
                                                set: explicit_set.unwrap_or(true),
                                            },
                                        );
                                    }
                                }
                            } else {
                                // Legacy edge records without per-record
                                // options.
                                let already_member =
                                    self.local.roles.get(member).is_some_and(|overlay| {
                                        matches!(overlay, RoleOverlay::Present(role) if role
                                            .member_of
                                            .contains(parent))
                                    });
                                if already_member
                                    && self.local.role_membership_grantors.iter().any(
                                        |provenance| {
                                            provenance.member == *member
                                                && provenance.role == *parent
                                        },
                                    )
                                {
                                    continue;
                                }
                                self.local.role_membership_grantors.retain(|provenance| {
                                    provenance.member != *member || provenance.role != *parent
                                });
                                let member_inherits = match self.local.roles.get(member) {
                                    Some(RoleOverlay::Present(role_state)) => role_state.inherits,
                                    _ => true,
                                };
                                self.local.role_membership_grantors.push(
                                    crate::_internal::model::role::RoleMembershipGrantor {
                                        member: member.clone(),
                                        role: parent.clone(),
                                        grantor: grantor.clone(),
                                        admin: explicit_admin.unwrap_or(false),
                                        inherit: self
                                            .pg_version()
                                            .satisfies(|version| version < 160_000)
                                            || explicit_inherit.unwrap_or(member_inherits),
                                        set: explicit_set.unwrap_or(true),
                                    },
                                );
                            }
                        }
                    }
                } else {
                    self.snapshot_role_membership_grantors();
                    self.local.role_membership_grantors_complete = false;
                    for member in &grantees {
                        touched.insert(member.clone());
                    }
                }
                for member in touched {
                    self.snapshot_role(&member);
                    if record_mode {
                        self.reconcile_membership_projection(&member);
                        continue;
                    }
                    // Legacy edge mutation; kept distinct from the record-based
                    // projection for catalog completeness that predates
                    // per-grantor rows.
                    let Some(RoleOverlay::Present(role)) = self.local.roles.get_mut(&member) else {
                        continue;
                    };
                    for parent in parents {
                        let is_new = !role.member_of.contains(parent);
                        if is_new {
                            role.member_of.push(parent.clone());
                        }

                        if explicit_admin == Some(true) {
                            if !role.can_administer_membership.contains(parent) {
                                role.can_administer_membership.push(parent.clone());
                            }
                        } else if explicit_admin == Some(false) {
                            role.can_administer_membership
                                .retain(|target| target != parent);
                        }

                        // PostgreSQL 15 and earlier record no per-membership
                        // inheritance option: every edge exists and the role's
                        // current INHERIT attribute controls traversal. From
                        // PostgreSQL 16 onward the option belongs to the edge.
                        let inherit_opt = if pg_version < 160_000 {
                            is_new.then_some(true)
                        } else {
                            explicit_inherit.or_else(|| is_new.then_some(role.inherits))
                        };
                        if inherit_opt == Some(true) {
                            if !role.can_inherit_from.contains(parent) {
                                role.can_inherit_from.push(parent.clone());
                            }
                        } else if inherit_opt == Some(false) {
                            role.can_inherit_from.retain(|target| target != parent);
                        }

                        let set_opt = explicit_set.or_else(|| is_new.then_some(true));
                        if set_opt == Some(true) {
                            if !role.can_set_role_to.contains(parent) {
                                role.can_set_role_to.push(parent.clone());
                            }
                        } else if set_opt == Some(false) {
                            role.can_set_role_to.retain(|target| target != parent);
                        }
                    }
                }
            }
            ResolvedGrantTarget::Schemas(schemas) => {
                let grantor = self.grantor_identity(grant.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(grant.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs = Self::non_table_privileges_for_target(&grant.privileges, &grant.target);
                self.snapshot_non_table_privileges();
                for schema in schemas {
                    let matrix = self
                        .local
                        .schema_privileges
                        .entry(schema.clone())
                        .or_default();
                    for grantee in &grantees {
                        matrix.grant_from(
                            grantee.clone(),
                            privs.clone(),
                            grantor.clone(),
                            grant.with_grant_option,
                        );
                    }
                }
            }
            ResolvedGrantTarget::Sequences(ids) => {
                let grantor = self.grantor_identity(grant.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(grant.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs = Self::non_table_privileges_for_target(&grant.privileges, &grant.target);
                self.snapshot_non_table_privileges();
                for id in ids {
                    let matrix = self
                        .local
                        .sequence_privileges
                        .entry(id.clone())
                        .or_default();
                    for grantee in &grantees {
                        matrix.grant_from(
                            grantee.clone(),
                            privs.clone(),
                            grantor.clone(),
                            grant.with_grant_option,
                        );
                    }
                }
            }
            ResolvedGrantTarget::Functions(ids)
            | ResolvedGrantTarget::Procedures(ids)
            | ResolvedGrantTarget::Routines(ids) => {
                let grantor = self.grantor_identity(grant.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(grant.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs = Self::non_table_privileges_for_target(&grant.privileges, &grant.target);
                self.snapshot_non_table_privileges();
                for id in ids {
                    let matrix = self
                        .local
                        .function_privileges
                        .entry(id.clone())
                        .or_default();
                    for grantee in &grantees {
                        matrix.grant_from(
                            grantee.clone(),
                            privs.clone(),
                            grantor.clone(),
                            grant.with_grant_option,
                        );
                    }
                }
            }
            ResolvedGrantTarget::Types(ids) | ResolvedGrantTarget::Domains(ids) => {
                let grantor = self.grantor_identity(grant.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(grant.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs = Self::non_table_privileges_for_target(&grant.privileges, &grant.target);
                self.snapshot_non_table_privileges();
                for id in ids {
                    let matrix = self.local.type_privileges.entry(id.clone()).or_default();
                    for grantee in &grantees {
                        matrix.grant_from(
                            grantee.clone(),
                            privs.clone(),
                            grantor.clone(),
                            grant.with_grant_option,
                        );
                    }
                }
            }
            _ => {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        MutationResult::Applied
    }

    fn non_table_privileges_for_target(
        spec: &crate::_internal::analysis::facts::PrivilegeSpec,
        target: &ResolvedGrantTarget,
    ) -> HashSet<Privilege> {
        use crate::_internal::analysis::facts::{PrivilegeFact, PrivilegeSpec};
        match spec {
            PrivilegeSpec::All => match target {
                ResolvedGrantTarget::Schemas(_) => {
                    [Privilege::Usage, Privilege::Create].into_iter().collect()
                }
                ResolvedGrantTarget::Sequences(_) => {
                    [Privilege::Usage, Privilege::Select, Privilege::Update]
                        .into_iter()
                        .collect()
                }
                ResolvedGrantTarget::Functions(_)
                | ResolvedGrantTarget::Procedures(_)
                | ResolvedGrantTarget::Routines(_) => [Privilege::Execute].into_iter().collect(),
                ResolvedGrantTarget::Types(_) | ResolvedGrantTarget::Domains(_) => {
                    [Privilege::Usage].into_iter().collect()
                }
                _ => HashSet::new(),
            },
            PrivilegeSpec::List(list) => list
                .iter()
                .filter_map(|p| match p {
                    PrivilegeFact::Select => Some(Privilege::Select),
                    PrivilegeFact::Insert => Some(Privilege::Insert),
                    PrivilegeFact::Update => Some(Privilege::Update),
                    PrivilegeFact::Delete => Some(Privilege::Delete),
                    PrivilegeFact::Truncate => Some(Privilege::Truncate),
                    PrivilegeFact::References => Some(Privilege::References),
                    PrivilegeFact::Trigger => Some(Privilege::Trigger),
                    PrivilegeFact::Maintain => Some(Privilege::Maintain),
                    PrivilegeFact::Usage => Some(Privilege::Usage),
                    PrivilegeFact::Create => Some(Privilege::Create),
                    PrivilegeFact::Execute => Some(Privilege::Execute),
                    _ => None,
                })
                .collect(),
        }
    }

    /// Record a REVOKE on the modeled objects, with the same taint-on-unknown
    /// policy as GRANT.
    pub(super) fn apply_revoke(&mut self, revoke: &RevokeMutation) -> MutationResult {
        if let Err(result) = self.validate_grant_targets(&revoke.target) {
            return result;
        }
        let revokees = match self.validate_role_facts(&revoke.revokees) {
            Ok(roles) => roles,
            Err(result) => return result,
        };
        if let Some(granted_by) = revoke.granted_by.as_ref()
            && let Err(result) = self.validate_role_facts(std::slice::from_ref(granted_by))
        {
            return result;
        }
        if revoke.grant_option_only {
            // Revoke only the re-grant capability; the effective privilege
            // remains in place. The complete grantor dependency chain is
            // still unavailable, so retain conservative evidence.
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
        if let Err(result) =
            self.validate_column_privileges(&revoke.column_privileges, &revoke.target)
        {
            return result;
        }
        if let Err(result) =
            Self::validate_non_table_grant_privileges(&revoke.privileges, &revoke.target)
        {
            return result;
        }
        let privileges = match self.resolve_grant_privileges(&revoke.privileges) {
            Ok(privileges) => privileges,
            Err(result) => return result,
        };
        let mut auth_privileges = privileges.clone();
        for (p_fact, _) in &revoke.column_privileges {
            match p_fact {
                PrivilegeFact::Select => {
                    auth_privileges.insert(Privilege::Select);
                }
                PrivilegeFact::Insert => {
                    auth_privileges.insert(Privilege::Insert);
                }
                PrivilegeFact::Update => {
                    auth_privileges.insert(Privilege::Update);
                }
                PrivilegeFact::References => {
                    auth_privileges.insert(Privilege::References);
                }
                PrivilegeFact::All => {
                    auth_privileges.extend([
                        Privilege::Select,
                        Privilege::Insert,
                        Privilege::Update,
                        Privilege::References,
                    ]);
                }
                _ => {}
            }
        }
        match &revoke.target {
            ResolvedGrantTarget::Tables(ids) => {
                let grantor = self.grantor_identity(revoke.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(revoke.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                for id in ids {
                    let authorization =
                        self.local
                            .relations
                            .get(id)
                            .and_then(|overlay| match overlay {
                                crate::_internal::model::relation::RelationOverlay::Present(
                                    relation,
                                ) => self.authorize_relation_grant(
                                    relation,
                                    &auth_privileges,
                                    grantor.as_ref(),
                                ),
                                crate::_internal::model::relation::RelationOverlay::Dropped => {
                                    Some(false)
                                }
                            });
                    match authorization {
                        Some(true) => {}
                        Some(false) => {
                            return MutationResult::conflict(format!(
                                "role '{}' lacks grant option on relation '{}'",
                                grantor
                                    .as_ref()
                                    .map_or_else(|| "unknown".to_string(), |r| r.name.clone()),
                                id
                            ));
                        }
                        None if grantor.is_some() => self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        ),
                        None => {}
                    }
                    if !privileges.is_empty() {
                        if grantor.is_some()
                            && self.local.relations.get(id).is_some_and(|overlay| {
                                matches!(
                                    overlay,
                                    crate::_internal::model::relation::RelationOverlay::Present(relation)
                                        if revokees.iter().any(|revokee| {
                                            if revoke.grant_option_only {
                                                !relation.privileges.targeted_grant_option_revoke_provenance_is_known(revokee, &privileges)
                                            } else {
                                                !relation.privileges.targeted_revoke_provenance_is_known(revokee, &privileges)
                                            }
                                        })
                                )
                            })
                        {
                            self.taint(
                                EvidenceCode::CatalogCoverageIncomplete,
                                EvidenceScope::Chain,
                            );
                        }
                        self.apply_revoke_to_relation(
                            id,
                            &privileges,
                            &revokees,
                            revoke.grant_option_only,
                            grantor.as_ref(),
                            revoke.cascade,
                        );
                    }
                }
                if !revoke.column_privileges.is_empty() {
                    self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
                }
            }
            ResolvedGrantTarget::AllTablesInSchema(schemas) => {
                let grantor = self.grantor_identity(revoke.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(revoke.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
                let target_ids: Vec<ObjectId> = self
                    .local
                    .relations
                    .iter()
                    .filter_map(|(id, overlay)| {
                        (schemas.contains(&id.schema)
                            && matches!(
                                overlay,
                                crate::_internal::model::relation::RelationOverlay::Present(_)
                            ))
                        .then_some(id.clone())
                    })
                    .collect();
                for id in &target_ids {
                    if grantor.is_some()
                        && self.local.relations.get(id).is_some_and(|overlay| {
                            matches!(
                                overlay,
                                crate::_internal::model::relation::RelationOverlay::Present(relation)
                                    if revokees.iter().any(|revokee| {
                                        if revoke.grant_option_only {
                                            !relation.privileges.targeted_grant_option_revoke_provenance_is_known(revokee, &privileges)
                                        } else {
                                            !relation.privileges.targeted_revoke_provenance_is_known(revokee, &privileges)
                                        }
                                    })
                            )
                        })
                    {
                        self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        );
                    }
                    self.apply_revoke_to_relation(
                        id,
                        &privileges,
                        &revokees,
                        revoke.grant_option_only,
                        grantor.as_ref(),
                        revoke.cascade,
                    );
                }
            }
            ResolvedGrantTarget::Roles(parents) => {
                if matches!(
                    revoke.role_option,
                    Some(RoleMembershipOptionFact::Inherit(_))
                        | Some(RoleMembershipOptionFact::Set(_))
                ) {
                    match self.pg_version().num() {
                        Some(version) if version < 160_000 => {
                            return MutationResult::conflict(
                                "per-membership TRUE/FALSE options require PostgreSQL 16+"
                                    .to_string(),
                            );
                        }
                        Some(_) => {}
                        None => {
                            // A conflict claims the server rejects the
                            // statement; an unknown version cannot prove that.
                            return self.unresolved(EvidenceCode::UnsupportedSemantics);
                        }
                    }
                }
                if revoke.cascade && !self.local.role_membership_grantors_complete {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
                let resolved_grantor = self.role_membership_grantor(revoke.granted_by.as_ref());
                if let Some(grantor) = resolved_grantor.as_ref() {
                    if self.local.roles_known {
                        let can_administer = if revoke.granted_by.is_some() {
                            self.present_role(&grantor.name)
                                .is_some_and(|role| {
                                    role.is_superuser
                                        || parents.iter().all(|parent| {
                                            role.can_administer_membership.contains(parent)
                                        })
                                })
                                .then_some(true)
                        } else {
                            parents.iter().try_fold(true, |allowed, parent| {
                                self.has_admin_privileges_on_role(grantor, parent)
                                    .map(|has_admin| allowed && has_admin)
                            })
                        };
                        match can_administer {
                            Some(true) => {}
                            Some(false) => {
                                return MutationResult::conflict(format!(
                                    "role '{}' lacks ADMIN OPTION for the revoked membership",
                                    grantor.name
                                ));
                            }
                            None => self.taint(
                                EvidenceCode::CatalogCoverageIncomplete,
                                EvidenceScope::Chain,
                            ),
                        }
                    } else {
                        self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        );
                    }
                } else if revoke.granted_by.is_some() || self.local.current_role_known {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
                let revoke_option = match revoke.role_option.as_ref() {
                    None => None,
                    Some(RoleMembershipOptionFact::Admin(false)) => {
                        Some(RoleMembershipOptionFact::Admin(false))
                    }
                    Some(RoleMembershipOptionFact::Inherit(false)) => {
                        Some(RoleMembershipOptionFact::Inherit(false))
                    }
                    Some(RoleMembershipOptionFact::Set(false)) => {
                        Some(RoleMembershipOptionFact::Set(false))
                    }
                    Some(_) => {
                        return self.unresolved(EvidenceCode::UnmodeledState);
                    }
                };
                if matches!(revoke_option, Some(RoleMembershipOptionFact::Admin(false)))
                    && revoke.cascade
                    && !self.local.role_membership_grantors_complete
                {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
                if revokees.iter().any(|member| member.name == "public") {
                    return self.unresolved(EvidenceCode::UnmodeledState);
                }
                let mut cascade_grantors = Vec::new();
                let record_mode =
                    resolved_grantor.is_some() && self.local.role_membership_grantors_complete;
                if record_mode {
                    let grantor = resolved_grantor
                        .as_ref()
                        .expect("record mode requires a grantor");
                    // Harvest the provenance set once, before the first record
                    // is mutated, when any record will actually be touched.
                    let any_match = revokees.iter().any(|member| {
                        parents.iter().any(|parent| {
                            self.membership_record_index(member, parent, grantor)
                                .is_some()
                        })
                    });
                    if any_match {
                        self.snapshot_role_membership_grantors();
                    }
                    let mut cascade_members = Vec::new();
                    for member in revokees {
                        for parent in parents {
                            let Some(index) =
                                self.membership_record_index(&member, parent, grantor)
                            else {
                                // PostgreSQL warns that the grant does not
                                // exist and leaves state untouched.
                                continue;
                            };
                            match revoke_option {
                                Some(RoleMembershipOptionFact::Admin(false)) => {
                                    let had_admin =
                                        self.local.role_membership_grantors[index].admin;
                                    // PostgreSQL ignores an admin-option
                                    // revoke on a record without admin.
                                    if !had_admin {
                                        continue;
                                    }
                                    let still_admin = self.membership_admin_from_other_record(
                                        &member,
                                        parent,
                                        Some(index),
                                    );
                                    let had_admin =
                                        self.local.role_membership_grantors[index].admin;
                                    if !revoke.cascade
                                        && had_admin
                                        && !still_admin
                                        && self
                                            .local
                                            .role_membership_grantors
                                            .iter()
                                            .any(|p| p.grantor == member && p.role == *parent)
                                    {
                                        return MutationResult::conflict(format!(
                                            "dependent privileges exist: role \"{}\" granted membership in \"{}\" to other roles; use CASCADE",
                                            member.name, parent.name
                                        ));
                                    }
                                    let record = &mut self.local.role_membership_grantors[index];
                                    record.admin = false;
                                    self.snapshot_role(&member);
                                    self.reconcile_membership_projection(&member);
                                    if revoke.cascade && !still_admin {
                                        cascade_members.push(member.clone());
                                    }
                                }
                                Some(RoleMembershipOptionFact::Inherit(false)) => {
                                    let record = &mut self.local.role_membership_grantors[index];
                                    record.inherit = false;
                                    self.snapshot_role(&member);
                                    self.reconcile_membership_projection(&member);
                                }
                                Some(RoleMembershipOptionFact::Set(false)) => {
                                    let record = &mut self.local.role_membership_grantors[index];
                                    record.set = false;
                                    self.snapshot_role(&member);
                                    self.reconcile_membership_projection(&member);
                                }
                                None => {
                                    let record = self.local.role_membership_grantors[index].clone();
                                    let had_admin = record.admin;
                                    let still_admin = self.membership_admin_from_other_record(
                                        &member,
                                        parent,
                                        Some(index),
                                    );
                                    if !revoke.cascade
                                        && had_admin
                                        && !still_admin
                                        && self
                                            .local
                                            .role_membership_grantors
                                            .iter()
                                            .any(|p| p.grantor == member && p.role == *parent)
                                    {
                                        return MutationResult::conflict(format!(
                                            "dependent privileges exist: role \"{}\" granted membership in \"{}\" to other roles; use CASCADE",
                                            member.name, parent.name
                                        ));
                                    }
                                    self.local.role_membership_grantors.remove(index);
                                    self.snapshot_role(&member);
                                    self.reconcile_membership_projection(&member);
                                    if had_admin && !still_admin {
                                        cascade_members.push(member.clone());
                                    }
                                }
                                Some(_) => unreachable!(
                                    "reconcile_membership_projection guarantees removal"
                                ),
                            }
                        }
                    }
                    if revoke.cascade && !cascade_members.is_empty() {
                        self.cascade_memberships_granted_by(&cascade_members);
                    }
                } else {
                    if revoke.cascade
                        && (revoke_option.is_none()
                            || matches!(
                                revoke_option,
                                Some(RoleMembershipOptionFact::Admin(false))
                            ))
                    {
                        cascade_grantors.extend(revokees.iter().cloned());
                    }
                    if !revoke.cascade
                        && (revoke_option.is_none()
                            || matches!(
                                revoke_option,
                                Some(RoleMembershipOptionFact::Admin(false))
                            ))
                    {
                        for member in &revokees {
                            let Some(RoleOverlay::Present(role)) = self.local.roles.get(member)
                            else {
                                continue;
                            };
                            for parent in parents {
                                let still_admin = match resolved_grantor.as_ref() {
                                    Some(grantor) => self.membership_admin_from_other_record(
                                        member,
                                        parent,
                                        self.membership_record_index(member, parent, grantor),
                                    ),
                                    None => {
                                        self.local
                                            .role_membership_grantors
                                            .iter()
                                            .filter(|r| {
                                                &r.member == member && &r.role == parent && r.admin
                                            })
                                            .count()
                                            >= 2
                                    }
                                };
                                if !still_admin
                                    && role.can_administer_membership.contains(parent)
                                    && self
                                        .local
                                        .role_membership_grantors
                                        .iter()
                                        .any(|p| p.grantor == *member && p.role == *parent)
                                {
                                    return MutationResult::conflict(format!(
                                        "dependent privileges exist: role \"{}\" granted membership in \"{}\" to other roles; use CASCADE",
                                        member.name, parent.name
                                    ));
                                }
                            }
                        }
                    }
                    if !revokees.is_empty()
                        && (revoke.cascade || revoke_option.is_none())
                        && self
                            .local
                            .role_membership_grantors
                            .iter()
                            .any(|provenance| {
                                revokees.contains(&provenance.member)
                                    && parents.contains(&provenance.role)
                            })
                    {
                        self.snapshot_role_membership_grantors();
                    }
                    for member in revokees {
                        self.snapshot_role(&member);
                        let Some(RoleOverlay::Present(role)) = self.local.roles.get_mut(&member)
                        else {
                            continue;
                        };
                        for parent in parents {
                            match revoke_option {
                                Some(RoleMembershipOptionFact::Admin(false)) => {
                                    role.can_administer_membership
                                        .retain(|target| target != parent);
                                }
                                Some(RoleMembershipOptionFact::Inherit(false)) => {
                                    role.can_inherit_from.retain(|target| target != parent);
                                }
                                Some(RoleMembershipOptionFact::Set(false)) => {
                                    role.can_set_role_to.retain(|target| target != parent);
                                }
                                None => {
                                    role.can_administer_membership
                                        .retain(|target| target != parent);
                                    role.can_inherit_from.retain(|target| target != parent);
                                    role.can_set_role_to.retain(|target| target != parent);
                                    role.member_of.retain(|target| target != parent);
                                    if revoke.cascade {
                                        cascade_grantors.push(member.clone());
                                    }
                                }
                                Some(_) => unreachable!(
                                    "reconcile_membership_projection guarantees removal"
                                ),
                            }
                            if revoke_option.is_some()
                                && matches!(
                                    revoke_option,
                                    Some(RoleMembershipOptionFact::Admin(false))
                                )
                                && revoke.cascade
                            {
                                cascade_grantors.push(member.clone());
                            }
                            if revoke_option.is_none() {
                                self.local.role_membership_grantors.retain(|provenance| {
                                    provenance.member != member || provenance.role != *parent
                                });
                            }
                        }
                    }
                    if revoke.cascade && !cascade_grantors.is_empty() {
                        self.cascade_role_memberships(&cascade_grantors);
                    }
                }
            }
            ResolvedGrantTarget::Schemas(schemas) => {
                let grantor = self.grantor_identity(revoke.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(revoke.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs =
                    Self::non_table_privileges_for_target(&revoke.privileges, &revoke.target);
                self.snapshot_non_table_privileges();
                for schema in schemas {
                    if let Some(matrix) = self.local.schema_privileges.get_mut(schema) {
                        for revokee in &revokees {
                            if revoke.grant_option_only {
                                matrix.revoke_grant_option_from(revokee, &privs, grantor.as_ref());
                            } else {
                                matrix.revoke_from_cascade(
                                    revokee,
                                    &privs,
                                    grantor.as_ref(),
                                    revoke.cascade,
                                );
                            }
                        }
                    }
                }
            }
            ResolvedGrantTarget::Sequences(ids) => {
                let grantor = self.grantor_identity(revoke.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(revoke.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs =
                    Self::non_table_privileges_for_target(&revoke.privileges, &revoke.target);
                self.snapshot_non_table_privileges();
                for id in ids {
                    if let Some(matrix) = self.local.sequence_privileges.get_mut(id) {
                        for revokee in &revokees {
                            if revoke.grant_option_only {
                                matrix.revoke_grant_option_from(revokee, &privs, grantor.as_ref());
                            } else {
                                matrix.revoke_from_cascade(
                                    revokee,
                                    &privs,
                                    grantor.as_ref(),
                                    revoke.cascade,
                                );
                            }
                        }
                    }
                }
            }
            ResolvedGrantTarget::Functions(ids)
            | ResolvedGrantTarget::Procedures(ids)
            | ResolvedGrantTarget::Routines(ids) => {
                let grantor = self.grantor_identity(revoke.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(revoke.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs =
                    Self::non_table_privileges_for_target(&revoke.privileges, &revoke.target);
                self.snapshot_non_table_privileges();
                for id in ids {
                    if let Some(matrix) = self.local.function_privileges.get_mut(id) {
                        for revokee in &revokees {
                            if revoke.grant_option_only {
                                matrix.revoke_grant_option_from(revokee, &privs, grantor.as_ref());
                            } else {
                                matrix.revoke_from_cascade(
                                    revokee,
                                    &privs,
                                    grantor.as_ref(),
                                    revoke.cascade,
                                );
                            }
                        }
                    }
                }
            }
            ResolvedGrantTarget::Types(ids) | ResolvedGrantTarget::Domains(ids) => {
                let grantor = self.grantor_identity(revoke.granted_by.as_ref());
                if let Err(result) =
                    self.validate_object_grantor(revoke.granted_by.is_some(), grantor.as_ref())
                {
                    return result;
                }
                let privs =
                    Self::non_table_privileges_for_target(&revoke.privileges, &revoke.target);
                self.snapshot_non_table_privileges();
                for id in ids {
                    if let Some(matrix) = self.local.type_privileges.get_mut(id) {
                        for revokee in &revokees {
                            if revoke.grant_option_only {
                                matrix.revoke_grant_option_from(revokee, &privs, grantor.as_ref());
                            } else {
                                matrix.revoke_from_cascade(
                                    revokee,
                                    &privs,
                                    grantor.as_ref(),
                                    revoke.cascade,
                                );
                            }
                        }
                    }
                }
            }
            _ => {
                self.taint(
                    EvidenceCode::CatalogCoverageIncomplete,
                    EvidenceScope::Chain,
                );
            }
        }
        MutationResult::Applied
    }

    /// Verifies that every object named in a `GRANT` or `REVOKE` target clause exists in the catalog
    /// and matches the expected object kind.
    fn validate_grant_targets(
        &mut self,
        target: &ResolvedGrantTarget,
    ) -> Result<(), MutationResult> {
        match target {
            ResolvedGrantTarget::Tables(ids) => {
                for id in ids {
                    self.ensure_relation_target(
                        id,
                        |kind| {
                            matches!(
                                kind,
                                crate::_internal::model::relation::RelationKind::Table
                                    | crate::_internal::model::relation::RelationKind::View
                                    | crate::_internal::model::relation::RelationKind::MaterializedView
                                    | crate::_internal::model::relation::RelationKind::ForeignTable
                            )
                        },
                        format!("grant target relation '{}' does not exist", id),
                        format!("grant target '{}' is not grantable", id),
                    )?;
                }
            }
            ResolvedGrantTarget::AllTablesInSchema(schemas)
            | ResolvedGrantTarget::AllSequencesInSchema(schemas)
            | ResolvedGrantTarget::AllFunctionsInSchema(schemas)
            | ResolvedGrantTarget::AllProceduresInSchema(schemas)
            | ResolvedGrantTarget::AllRoutinesInSchema(schemas)
            | ResolvedGrantTarget::Schemas(schemas) => {
                for schema in schemas {
                    self.ensure_schema_target(schema)?;
                }
            }
            ResolvedGrantTarget::Sequences(ids) => {
                for id in ids {
                    match self.local.sequences.get(id) {
                        Some(crate::_internal::model::sequence::SequenceOverlay::Present(_)) => {}
                        Some(crate::_internal::model::sequence::SequenceOverlay::Dropped) => {
                            return Err(MutationResult::conflict(format!(
                                "grant target sequence '{}' does not exist",
                                id
                            )));
                        }
                        None if self.baseline_covers_family_object(
                            id,
                            crate::_internal::db::cache::CatalogFamily::Sequences,
                        ) =>
                        {
                            return Err(MutationResult::conflict(format!(
                                "grant target sequence '{}' does not exist",
                                id
                            )));
                        }
                        None => return Err(self.unresolved(EvidenceCode::UnknownObjectState)),
                    }
                }
            }
            ResolvedGrantTarget::Functions(ids) => {
                for id in ids {
                    match self.routine_lookup(id, |kind| {
                        kind != crate::_internal::model::function::RoutineKind::Procedure
                    }) {
                        ObjectLookup::Present => {}
                        ObjectLookup::WrongKind => {
                            return Err(MutationResult::conflict(format!(
                                "grant target '{}' is not a function",
                                id
                            )));
                        }
                        ObjectLookup::Tombstone | ObjectLookup::AuthoritativelyAbsent => {
                            return Err(MutationResult::conflict(format!(
                                "grant target function '{}' does not exist",
                                id
                            )));
                        }
                        ObjectLookup::Unknown => {
                            return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                        }
                    }
                }
            }
            ResolvedGrantTarget::Procedures(ids) => {
                for id in ids {
                    self.ensure_routine_target(
                        id,
                        crate::_internal::model::function::RoutineKind::Procedure,
                        format!("grant target procedure '{}' does not exist", id),
                        format!("grant target '{}' is not a procedure", id),
                    )?;
                }
            }
            ResolvedGrantTarget::Routines(ids) => {
                for id in ids {
                    match self.local.functions.get(id) {
                        Some(crate::_internal::model::function::FunctionOverlay::Present(_)) => {}
                        Some(crate::_internal::model::function::FunctionOverlay::Dropped) => {
                            return Err(MutationResult::conflict(format!(
                                "grant target routine '{}' does not exist",
                                id
                            )));
                        }
                        None if self.baseline_covers_family_object(
                            id,
                            crate::_internal::db::cache::CatalogFamily::Routines,
                        ) =>
                        {
                            return Err(MutationResult::conflict(format!(
                                "grant target routine '{}' does not exist",
                                id
                            )));
                        }
                        None => return Err(self.unresolved(EvidenceCode::UnknownObjectState)),
                    }
                }
            }
            ResolvedGrantTarget::Domains(ids) => {
                for id in ids {
                    match self.type_lookup(id, |k| {
                        matches!(k, crate::_internal::model::types::TypeKind::Domain { .. })
                    }) {
                        ObjectLookup::Present => {}
                        ObjectLookup::WrongKind => {
                            return Err(MutationResult::conflict(format!(
                                "grant target '{}' is not a domain",
                                id
                            )));
                        }
                        ObjectLookup::Tombstone | ObjectLookup::AuthoritativelyAbsent => {
                            return Err(MutationResult::conflict(format!(
                                "grant target domain '{}' does not exist",
                                id
                            )));
                        }
                        ObjectLookup::Unknown => {
                            return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                        }
                    }
                }
            }
            ResolvedGrantTarget::Types(ids) => {
                for id in ids {
                    match self.type_lookup(id, |_| true) {
                        ObjectLookup::Present => {}
                        ObjectLookup::WrongKind => {}
                        ObjectLookup::Tombstone | ObjectLookup::AuthoritativelyAbsent => {
                            if self.resolve_type_reference(&id.to_string()).is_none() {
                                return Err(MutationResult::conflict(format!(
                                    "grant target type '{}' does not exist",
                                    id
                                )));
                            }
                        }
                        ObjectLookup::Unknown => {
                            return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                        }
                    }
                }
            }
            ResolvedGrantTarget::ForeignDataWrappers(names) => {
                for name in names {
                    if !self.local.foreign_data_wrappers.contains_key(name)
                        && self.local.foreign_data_wrappers_authoritative
                    {
                        return Err(MutationResult::conflict(format!(
                            "foreign-data wrapper \"{name}\" does not exist"
                        )));
                    }
                }
            }
            ResolvedGrantTarget::ForeignServers(names) => {
                for name in names {
                    if !self.local.foreign_servers.contains_key(name)
                        && self.local.foreign_servers_authoritative
                    {
                        return Err(MutationResult::conflict(format!(
                            "server \"{name}\" does not exist"
                        )));
                    }
                }
            }
            ResolvedGrantTarget::Languages(names) => {
                for name in names {
                    if !self.local.languages.contains_key(name)
                        && self.local.languages_authoritative
                    {
                        return Err(MutationResult::conflict(format!(
                            "language \"{name}\" does not exist"
                        )));
                    }
                }
            }
            ResolvedGrantTarget::Databases(_)
            | ResolvedGrantTarget::Tablespaces(_)
            | ResolvedGrantTarget::LargeObjects(_)
            | ResolvedGrantTarget::Parameters(_)
            | ResolvedGrantTarget::PropertyGraphs(_) => {}
            ResolvedGrantTarget::Roles(roles) => {
                for role in roles {
                    match self.role_lookup(role) {
                        RoleLookup::Present => {}
                        RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {
                            return Err(MutationResult::conflict(format!(
                                "role '{}' does not exist",
                                role.name
                            )));
                        }
                        RoleLookup::Unknown => {
                            return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                        }
                        RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn require_strict_roles(
        &mut self,
        facts: &[RoleFact],
    ) -> Result<Vec<ObjectId>, MutationResult> {
        let mut ids = Vec::with_capacity(facts.len());
        for fact in facts {
            let Some((name, identity_known)) = self.role_fact_identity(fact) else {
                return Err(self.unresolved(EvidenceCode::UnresolvedReference));
            };
            if !identity_known {
                return Err(self.unresolved(EvidenceCode::UnresolvedReference));
            }
            let id = ObjectId::new("", name.clone());
            match self.role_lookup(&id) {
                RoleLookup::Present => ids.push(id),
                RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {
                    return Err(MutationResult::conflict(format!(
                        "role '{}' does not exist",
                        name
                    )));
                }
                RoleLookup::Unknown => {
                    return Err(self.unresolved(EvidenceCode::UnknownObjectState));
                }
                RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
            }
        }
        Ok(ids)
    }

    pub(super) fn validate_role_facts(
        &mut self,
        facts: &[RoleFact],
    ) -> Result<Vec<ObjectId>, MutationResult> {
        let mut ids = Vec::with_capacity(facts.len());
        for fact in facts {
            let Some((name, _identity_known)) = self.role_fact_identity(fact) else {
                return Err(self.unresolved(EvidenceCode::UnresolvedReference));
            };
            // PUBLIC is a PostgreSQL pseudo-role, not a row in pg_roles.
            // Unquoted PUBLIC is resolved to "public" by the AST identifier rules.
            // A quoted "PUBLIC" resolves to "PUBLIC", which is a distinct literal role.
            if name == "public" {
                ids.push(ObjectId::new("", "public"));
                continue;
            }
            let id = ObjectId::new("", name.clone());
            match self.role_lookup(&id) {
                RoleLookup::Present => ids.push(id),
                RoleLookup::Tombstone | RoleLookup::AuthoritativelyAbsent => {
                    return Err(MutationResult::conflict(format!(
                        "role '{}' does not exist",
                        name
                    )));
                }
                RoleLookup::Unknown => {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                    // A cache without a complete role catalog cannot prove
                    // the role's existence, but the privilege grant itself
                    // is still useful state. Preserve it while making the
                    // uncertainty explicit instead of silently dropping it.
                    ids.push(id);
                }
                RoleLookup::WrongKind => unreachable!("roles have a dedicated namespace"),
            }
        }
        Ok(ids)
    }
}

fn role_references(role: &RoleState, id: &ObjectId) -> bool {
    role.member_of.contains(id)
        || role.can_administer_membership.contains(id)
        || role.can_inherit_from.contains(id)
        || role.can_set_role_to.contains(id)
}

fn replace_role_reference(ids: &mut [ObjectId], old: &ObjectId, new: &ObjectId) {
    for id in ids {
        replace_role_id(id, old, new);
    }
}

fn replace_role_id(id: &mut ObjectId, old: &ObjectId, new: &ObjectId) {
    if id == old {
        *id = new.clone();
    }
}

fn rename_role_context(state: &mut AnalysisState, old_id: &ObjectId, new_id: &ObjectId) {
    let old_name = old_id.name.as_str();
    let new_name = new_id.name.as_str();
    let rename = |value: &mut String, known: bool| {
        if known && value == old_name {
            *value = new_name.to_string();
        }
    };
    rename(
        &mut state.local.current_role,
        state.local.current_role_known,
    );
    rename(
        &mut state.local.persistent_current_role,
        state.local.persistent_current_role_known,
    );
    rename(
        &mut state.local.session_role,
        state.local.session_role_known,
    );
    rename(
        &mut state.local.persistent_session_role,
        state.local.persistent_session_role_known,
    );
    rename(
        &mut state.local.authenticated_role,
        state.local.authenticated_role_known,
    );
}
