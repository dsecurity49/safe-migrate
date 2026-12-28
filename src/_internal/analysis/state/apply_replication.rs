//! State transitions for logical replication (`CREATE/ALTER/DROP PUBLICATION` and `SUBSCRIPTION`).
//!
//! Validates published tables (rejecting views, unlogged/temp tables, and invalid column lists
//! or row filters), publication parameters, and subscription options/transaction rules.

use super::*;
use super::{AnalysisState, MutationResult, ObjectLookup};
use crate::_internal::analysis::evidence::{EvidenceCode, EvidenceScope};
use crate::_internal::analysis::graph::{DependencyEdge, DependencyKind};
use crate::_internal::analysis::mutations::{
    AlterPublicationMutation, AlterSubscriptionMutation, CreatePublicationMutation,
    CreateSubscriptionMutation, DropPublicationMutation, DropSubscriptionMutation,
};
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::model::replication::{PublicationOverlay, SubscriptionOverlay};
use std::collections::HashSet;

type PublicationLookup = ObjectLookup;
type SubscriptionLookup = ObjectLookup;

impl AnalysisState {
    fn publication_lookup(&self, name: &str) -> PublicationLookup {
        match self.local.publications.get(name) {
            Some(PublicationOverlay::Present(_)) => PublicationLookup::Present,
            Some(PublicationOverlay::Dropped) => PublicationLookup::Tombstone,
            None if self.baseline_is_available() => PublicationLookup::AuthoritativelyAbsent,
            None => PublicationLookup::Unknown,
        }
    }

    fn subscription_lookup(&self, name: &str) -> SubscriptionLookup {
        match self.local.subscriptions.get(name) {
            Some(SubscriptionOverlay::Present(_)) => SubscriptionLookup::Present,
            Some(SubscriptionOverlay::Dropped) => SubscriptionLookup::Tombstone,
            None if self.baseline_is_available() => SubscriptionLookup::AuthoritativelyAbsent,
            None => SubscriptionLookup::Unknown,
        }
    }

    /// Create a publication, tainting scope it cannot verify.
    pub(super) fn apply_create_publication(
        &mut self,
        p: &CreatePublicationMutation,
    ) -> MutationResult {
        match self.publication_lookup(&p.name) {
            PublicationLookup::Present => {
                return MutationResult::conflict(format!(
                    "publication '{}' already exists",
                    p.name
                ));
            }
            PublicationLookup::Unknown => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            PublicationLookup::Tombstone | PublicationLookup::AuthoritativelyAbsent => {}
            PublicationLookup::WrongKind => {
                unreachable!("publication names have a dedicated namespace")
            }
        }
        let scope = self.normalize_publication_scope(&p.scope);
        if p.all_sequences && self.pg_version().num().is_some_and(|v| v < 190_000) {
            return MutationResult::conflict(
                "publication FOR ALL SEQUENCES requires PostgreSQL 19 or later".to_string(),
            );
        }
        if let crate::_internal::analysis::facts::PublicationScope::AllTables { except } = &scope
            && !except.is_empty()
            && self.pg_version().num().is_some_and(|v| v < 190_000)
        {
            return MutationResult::conflict(
                "publication FOR ALL TABLES EXCEPT requires PostgreSQL 19 or later".to_string(),
            );
        }
        if let Some(version) = self.pg_version().num()
            && version < 150_000
            && let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) = &scope
            && objects.iter().any(|obj| {
                matches!(
                    obj,
                    crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables { .. } | crate::_internal::analysis::facts::PublicationObjectFact::CurrentSchemaShorthand
                        | crate::_internal::analysis::facts::PublicationObjectFact::Table {
                            columns: Some(_),
                            ..
                        }
                        | crate::_internal::analysis::facts::PublicationObjectFact::Table {
                            row_filter: Some(_),
                            ..
                        }
                )
            })
        {
            return MutationResult::conflict(format!(
                "publication FOR TABLES IN SCHEMA, column lists, and row filters require PostgreSQL 15 or later, but the baseline reports {version}"
            ));
        }
        if let Err(reason) = self.validate_publication_scope(&scope) {
            return MutationResult::conflict(reason);
        }
        if let Err(conflict) = self.validate_publication_params(&p.params) {
            return conflict;
        }
        self.taint_inheritance_sensitive_publication_scope(&scope);
        self.snapshot_publication(&p.name);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let generation = self.local.generation_counter;

        let owner = self
            .local
            .current_role_known
            .then(|| self.local.current_role.clone());
        self.local.publications.insert(
            p.name.clone(),
            crate::_internal::model::replication::PublicationOverlay::Present(
                crate::_internal::model::replication::PublicationState {
                    name: p.name.clone(),
                    owner,
                    scope: scope.clone(),
                    params: self.effective_publication_params(&p.params),
                    generation,
                    all_sequences: p.all_sequences,
                },
            ),
        );

        self.sync_publication_rel_columns(&p.name, &scope, false);
        if let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) = &scope {
            self.snapshot_graph();
            for obj in objects {
                if let crate::_internal::analysis::facts::PublicationObjectFact::Table {
                    name,
                    ..
                } = obj
                {
                    let table_id = self.resolve_relation_id(name);
                    self.local.graph.add_edge(DependencyEdge::new(
                        table_id,
                        ObjectId::new("public", &p.name),
                        DependencyKind::PublicationIncludes {
                            publication_name: p.name.clone(),
                        },
                    ));
                }
            }
        }
        MutationResult::Applied
    }

    /// Expand a publication's explicit `WITH (...)` params into the effective
    /// parameter set PostgreSQL reports in `pg_publication`.  The differential
    /// harness compares these effective values, so the simulator must model
    /// the same defaults: `publish` (all four operations by default, kept in
    /// canonical order), `publish_via_partition_root` (default false), and,
    /// on PostgreSQL 18+, `publish_generated_columns` (default none).
    fn validate_publication_params(
        &self,
        params: &[crate::_internal::analysis::facts::AttributeFact],
    ) -> Result<(), MutationResult> {
        for param in params {
            let name = param.name.to_ascii_lowercase();
            match name.as_str() {
                "publish" => {
                    let raw = param.value.as_deref().unwrap_or("");
                    for part in raw.split(',') {
                        let tok = part.trim();
                        if tok.is_empty() {
                            continue;
                        }
                        if !matches!(
                            tok.to_ascii_lowercase().as_str(),
                            "insert" | "update" | "delete" | "truncate"
                        ) {
                            return Err(MutationResult::conflict(format!(
                                "unrecognized \"publish\" value: \"{tok}\""
                            )));
                        }
                    }
                }
                "publish_via_partition_root" => {
                    if let Some(raw) = param.value.as_deref() {
                        let low = raw.trim().to_ascii_lowercase();
                        if !matches!(
                            low.as_str(),
                            "true"
                                | "false"
                                | "on"
                                | "off"
                                | "yes"
                                | "no"
                                | "1"
                                | "0"
                                | "t"
                                | "f"
                                | "y"
                                | "n"
                        ) {
                            return Err(MutationResult::conflict(format!(
                                "publish_via_partition_root requires a Boolean value, got \"{raw}\""
                            )));
                        }
                    }
                }
                "publish_generated_columns" => {
                    if self.pg_version().conservative_num() < 180_000 {
                        return Err(MutationResult::conflict(
                            "unrecognized publication parameter \"publish_generated_columns\""
                                .to_string(),
                        ));
                    }
                    let raw = param.value.as_deref().unwrap_or("");
                    if !matches!(raw.trim().to_ascii_lowercase().as_str(), "none" | "stored") {
                        return Err(MutationResult::conflict(format!(
                            "unrecognized value for publication parameter \"publish_generated_columns\": \"{raw}\""
                        )));
                    }
                }
                _ => {
                    return Err(MutationResult::conflict(format!(
                        "unrecognized publication parameter \"{}\"",
                        param.name
                    )));
                }
            }
        }
        Ok(())
    }

    fn effective_publication_params(
        &self,
        explicit: &[crate::_internal::analysis::facts::AttributeFact],
    ) -> Vec<crate::_internal::analysis::facts::AttributeFact> {
        use crate::_internal::analysis::facts::AttributeFact;
        let canonical_operations = ["insert", "update", "delete", "truncate"];
        let publish_value = match explicit.iter().find(|fact| fact.name == "publish") {
            Some(fact) => canonical_operations
                .iter()
                .filter(|operation| {
                    fact.value
                        .as_deref()
                        .unwrap_or("")
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case(operation))
                })
                .copied()
                .collect::<Vec<_>>()
                .join(", "),
            None => canonical_operations.join(", "),
        };
        let mut params = vec![
            AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some(publish_value),
            },
            AttributeFact {
                name: "publish_via_partition_root".to_string(),
                namespace: None,
                value: Some(
                    explicit
                        .iter()
                        .find(|fact| fact.name == "publish_via_partition_root")
                        .and_then(|fact| fact.value.clone())
                        .unwrap_or_else(|| "false".to_string()),
                ),
            },
        ];
        if self.pg_version().conservative_num() >= 180_000 {
            params.push(AttributeFact {
                name: "publish_generated_columns".to_string(),
                namespace: None,
                value: Some(
                    explicit
                        .iter()
                        .find(|fact| fact.name == "publish_generated_columns")
                        .and_then(|fact| fact.value.clone())
                        .unwrap_or_else(|| "none".to_string()),
                ),
            });
        }
        params
    }

    /// Apply publication membership, option, owner, and rename changes.
    pub(super) fn apply_alter_publication(
        &mut self,
        p: &AlterPublicationMutation,
    ) -> MutationResult {
        match self.publication_lookup(&p.name) {
            PublicationLookup::Present => {}
            PublicationLookup::Tombstone | PublicationLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "publication '{}' does not exist",
                    p.name
                ));
            }
            PublicationLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            PublicationLookup::WrongKind => {
                unreachable!("publication names have a dedicated namespace")
            }
        }
        // Validate a rename destination before taking statement snapshots or
        // advancing generation state.  In a scoped/incomplete catalog an
        // absent destination is not authoritative, so applying the rename
        // would hide a possible namespace collision.
        if let crate::_internal::analysis::facts::AlterPublicationActionFact::Rename { to } =
            &p.action
        {
            match self.publication_lookup(to) {
                PublicationLookup::Present => {
                    return MutationResult::conflict(format!(
                        "publication '{}' already exists",
                        to
                    ));
                }
                PublicationLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
                PublicationLookup::Tombstone
                | PublicationLookup::AuthoritativelyAbsent
                | PublicationLookup::WrongKind => {}
            }
        }
        if let crate::_internal::analysis::facts::AlterPublicationActionFact::OwnerChange(role) =
            &p.action
            && let Some((owner, known)) = self.role_fact_identity(role)
            && known
            && self.local.roles_known
            && self.present_role(&owner).is_none()
        {
            return MutationResult::conflict(format!("role '{}' does not exist", owner));
        }
        use crate::_internal::analysis::facts::AlterPublicationActionFact;

        let current_scope = match self.local.publications.get(&p.name) {
            Some(crate::_internal::model::replication::PublicationOverlay::Present(
                publication,
            )) => publication.scope.clone(),
            _ => unreachable!("publication existence checked above"),
        };
        let mut replacement_scope = None;
        let mut is_set_objects = false;
        let mut rename_to = None;
        match &p.action {
            AlterPublicationActionFact::AddObjects(additions) => {
                let additions_scope = self.normalize_publication_scope(
                    &crate::_internal::analysis::facts::PublicationScope::Explicit(
                        additions.clone(),
                    ),
                );
                if let Some(version) = self.pg_version().num()
                    && version < 150_000
                    && let crate::_internal::analysis::facts::PublicationScope::Explicit(objs) =
                        &additions_scope
                    && objs.iter().any(|obj| {
                        matches!(
                            obj,
                            crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                columns: Some(_),
                                ..
                            } | crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                row_filter: Some(_),
                                ..
                            } | crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables { .. }
                        )
                    })
                {
                    return MutationResult::conflict(
                        "publication column lists, row filters, and TABLES IN SCHEMA require PostgreSQL 15 or newer",
                    );
                }
                if let Err(reason) = self.validate_publication_scope(&additions_scope) {
                    return MutationResult::conflict(reason);
                }
                self.taint_inheritance_sensitive_publication_scope(&additions_scope);
                let crate::_internal::analysis::facts::PublicationScope::Explicit(mut objects) =
                    current_scope
                else {
                    return MutationResult::conflict(format!(
                        "publication '{}' already includes all tables",
                        p.name
                    ));
                };
                let crate::_internal::analysis::facts::PublicationScope::Explicit(norm_additions) =
                    additions_scope
                else {
                    unreachable!("normalized explicit scope stays explicit");
                };
                let mut keys: HashSet<String> = objects
                    .iter()
                    .map(|object| self.publication_object_key(object))
                    .collect();
                for addition in norm_additions {
                    let key = self.publication_object_key(&addition);
                    if !keys.insert(key) {
                        return MutationResult::conflict(format!(
                            "publication '{}' already contains the requested object",
                            p.name
                        ));
                    }
                    objects.push(addition);
                }
                replacement_scope =
                    Some(crate::_internal::analysis::facts::PublicationScope::Explicit(objects));
            }
            AlterPublicationActionFact::SetAll {
                all_tables,
                except,
                all_sequences,
            } => {
                if (*all_sequences || !except.is_empty())
                    && self.pg_version().num().is_some_and(|v| v < 190_000)
                {
                    return MutationResult::conflict(
                        "ALTER PUBLICATION SET ALL SEQUENCES / EXCEPT requires PostgreSQL 19 or later".to_string(),
                    );
                }
                if *all_tables {
                    is_set_objects = true;
                    replacement_scope = Some(
                        crate::_internal::analysis::facts::PublicationScope::AllTables {
                            except: except.clone(),
                        },
                    );
                }
                self.snapshot_publication(&p.name);
                if let Some(PublicationOverlay::Present(existing)) =
                    self.local.publications.get_mut(&p.name)
                {
                    existing.all_sequences = *all_sequences;
                }
            }
            AlterPublicationActionFact::SetObjects(scope) => {
                if matches!(
                    current_scope,
                    crate::_internal::analysis::facts::PublicationScope::AllTables { .. }
                ) {
                    return MutationResult::conflict(format!(
                        "publication '{}' is defined as FOR ALL TABLES and cannot use SET TABLE/TABLES IN SCHEMA",
                        p.name
                    ));
                }
                let norm_scope = self.normalize_publication_scope(scope);
                if let Some(version) = self.pg_version().num()
                    && version < 150_000
                    && let crate::_internal::analysis::facts::PublicationScope::Explicit(objs) =
                        &norm_scope
                    && objs.iter().any(|obj| {
                        matches!(
                            obj,
                            crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                columns: Some(_),
                                ..
                            } | crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                row_filter: Some(_),
                                ..
                            } | crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables { .. }
                        )
                    })
                {
                    return MutationResult::conflict(
                        "publication column lists, row filters, and TABLES IN SCHEMA require PostgreSQL 15 or newer",
                    );
                }
                if let Err(reason) = self.validate_publication_scope(&norm_scope) {
                    return MutationResult::conflict(reason);
                }
                self.taint_inheritance_sensitive_publication_scope(&norm_scope);
                is_set_objects = true;
                replacement_scope = Some(norm_scope);
            }
            AlterPublicationActionFact::DropObjects(removals) => {
                self.taint_inheritance_sensitive_publication_scope(
                    &crate::_internal::analysis::facts::PublicationScope::Explicit(
                        removals.clone(),
                    ),
                );
                let crate::_internal::analysis::facts::PublicationScope::Explicit(mut objects) =
                    current_scope
                else {
                    return MutationResult::conflict(format!(
                        "publication '{}' includes all tables",
                        p.name
                    ));
                };
                for removal in removals {
                    let key = self.publication_object_key(removal);
                    let Some(position) = objects
                        .iter()
                        .position(|object| self.publication_object_key(object) == key)
                    else {
                        return MutationResult::conflict(format!(
                            "publication '{}' does not contain the requested object",
                            p.name
                        ));
                    };
                    objects.remove(position);
                }
                replacement_scope =
                    Some(crate::_internal::analysis::facts::PublicationScope::Explicit(objects));
            }
            AlterPublicationActionFact::SetOptions(options) => {
                if let Err(conflict) = self.validate_publication_params(options) {
                    return conflict;
                }
                let mut explicit = Vec::new();
                if let Some(crate::_internal::model::replication::PublicationOverlay::Present(
                    publication,
                )) = self.local.publications.get(&p.name)
                {
                    explicit = publication.params.clone();
                }
                for option in options {
                    explicit.retain(|existing| existing.name != option.name);
                    explicit.push(option.clone());
                }
                let effective = self.effective_publication_params(&explicit);
                self.snapshot_publication(&p.name);
                if let Some(crate::_internal::model::replication::PublicationOverlay::Present(
                    publication,
                )) = self.local.publications.get_mut(&p.name)
                {
                    publication.params = effective;
                }
            }
            AlterPublicationActionFact::OwnerChange(role) => {
                self.snapshot_publication(&p.name);
                if let Some((owner, known)) = self.role_fact_identity(role) {
                    if known {
                        if !self.local.roles_known {
                            self.taint(
                                EvidenceCode::CatalogCoverageIncomplete,
                                EvidenceScope::Chain,
                            );
                        }
                        if let Some(
                            crate::_internal::model::replication::PublicationOverlay::Present(
                                publication,
                            ),
                        ) = self.local.publications.get_mut(&p.name)
                        {
                            publication.owner = Some(owner);
                        }
                    } else {
                        self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
                        if let Some(
                            crate::_internal::model::replication::PublicationOverlay::Present(
                                publication,
                            ),
                        ) = self.local.publications.get_mut(&p.name)
                        {
                            publication.owner = None;
                        }
                    }
                } else {
                    self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
                    if let Some(
                        crate::_internal::model::replication::PublicationOverlay::Present(
                            publication,
                        ),
                    ) = self.local.publications.get_mut(&p.name)
                    {
                        publication.owner = None;
                    }
                }
            }
            AlterPublicationActionFact::Rename { to } => {
                rename_to = Some(to.clone());
            }
        }

        self.snapshot_publication(&p.name);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let new_gen = self.local.generation_counter;
        if let Some(scope) = replacement_scope {
            let scope = self.normalize_publication_scope(&scope);
            if let Some(crate::_internal::model::replication::PublicationOverlay::Present(
                publication,
            )) = self.local.publications.get_mut(&p.name)
            {
                publication.scope = scope.clone();
            }
            self.replace_publication_edges(&p.name, &scope, !is_set_objects);
        }
        if let Some(crate::_internal::model::replication::PublicationOverlay::Present(
            publication,
        )) = self.local.publications.get_mut(&p.name)
        {
            publication.generation = new_gen;
        }
        if let Some(to) = rename_to {
            self.snapshot_publication(&to);
            let Some(crate::_internal::model::replication::PublicationOverlay::Present(
                mut publication,
            )) = self.local.publications.remove(&p.name)
            else {
                unreachable!("publication existence checked above");
            };
            publication.name = to.clone();
            self.local.publications.insert(
                to.clone(),
                crate::_internal::model::replication::PublicationOverlay::Present(publication),
            );
            self.snapshot_publication_rel_columns();
            let moved: Vec<_> = self
                .local
                .publication_rel_columns
                .keys()
                .filter(|(pub_name, _)| pub_name == &p.name)
                .cloned()
                .collect();
            for (pub_name, rel_id) in moved {
                if let Some(cols) = self
                    .local
                    .publication_rel_columns
                    .remove(&(pub_name, rel_id.clone()))
                {
                    self.local
                        .publication_rel_columns
                        .insert((to.clone(), rel_id), cols);
                }
            }
            self.snapshot_graph_full();
            self.local.graph.rename_publication(&p.name, &to);
        }
        MutationResult::Applied
    }

    /// Validates and applies `DROP PUBLICATION`, removing the publication and any `PublicationIncludes` edges.
    pub(super) fn apply_drop_publication(&mut self, p: &DropPublicationMutation) -> MutationResult {
        let mut present_names = Vec::new();
        let mut unknown_target = false;
        for name in &p.names {
            match self.publication_lookup(name) {
                PublicationLookup::Present => present_names.push(name.clone()),
                PublicationLookup::Tombstone => {
                    if !p.if_exists {
                        return MutationResult::conflict(format!(
                            "publication '{}' does not exist",
                            name
                        ));
                    }
                }
                PublicationLookup::AuthoritativelyAbsent if p.if_exists => {}
                PublicationLookup::Unknown if p.if_exists => {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
                    unknown_target = true;
                }
                PublicationLookup::AuthoritativelyAbsent => {
                    return MutationResult::conflict(format!(
                        "publication '{}' does not exist",
                        name
                    ));
                }
                PublicationLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
                PublicationLookup::WrongKind => {
                    unreachable!("publication names have a dedicated namespace")
                }
            }
        }
        if unknown_target {
            return self.unresolved(EvidenceCode::UnknownObjectState);
        }
        if !present_names.is_empty() {
            self.snapshot_publication_rel_columns();
            self.local
                .publication_rel_columns
                .retain(|(pub_name, _), _| !present_names.contains(pub_name));
        }
        for name in &present_names {
            self.snapshot_publication(name);
            self.local.publications.insert(
                name.clone(),
                crate::_internal::model::replication::PublicationOverlay::Dropped,
            );
        }
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|e| {
            !(matches!(e.kind, DependencyKind::PublicationIncludes { .. })
                && present_names.contains(&e.referenced.name))
        });
        if present_names.is_empty() {
            MutationResult::NoOp
        } else {
            MutationResult::Applied
        }
    }

    /// Create a subscription, tainting an unverifiable name.
    pub(super) fn apply_create_subscription(
        &mut self,
        s: &CreateSubscriptionMutation,
    ) -> MutationResult {
        let name = s.name.clone().unwrap_or_else(|| "unnamed_sub".into());
        match self.subscription_lookup(&name) {
            SubscriptionLookup::Present => {
                return MutationResult::conflict(format!("subscription '{}' already exists", name));
            }
            SubscriptionLookup::Unknown => {
                self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Chain);
            }
            SubscriptionLookup::Tombstone | SubscriptionLookup::AuthoritativelyAbsent => {}
            SubscriptionLookup::WrongKind => {
                unreachable!("subscription names have a dedicated namespace")
            }
        }

        if matches!(
            &s.connection,
            crate::_internal::analysis::facts::ConnectionTarget::Server(_)
        ) && self.pg_version().num().is_some_and(|v| v < 190_000)
        {
            return MutationResult::conflict(
                "CREATE SUBSCRIPTION ... SERVER requires PostgreSQL 19 or later".to_string(),
            );
        }
        if let crate::_internal::analysis::facts::ConnectionTarget::Server(Some(server_name)) =
            &s.connection
            && self.local.foreign_servers_authoritative
            && !self.local.foreign_servers.contains_key(server_name)
        {
            return MutationResult::conflict(format!("server \"{server_name}\" does not exist"));
        }
        let params = s.params.as_deref();
        if let Err(result) = self.validate_subscription_options(params) {
            return result;
        }
        let connects_to_publisher =
            Self::subscription_boolean_option(params, "connect") != Some(false);
        if !connects_to_publisher
            && ["create_slot", "enabled", "copy_data"]
                .iter()
                .any(|name| Self::subscription_boolean_option(params, name) == Some(true))
        {
            return MutationResult::conflict(format!(
                "subscription '{}' cannot enable connection-dependent options when connect is false",
                name
            ));
        }
        let creates_slot = connects_to_publisher
            && Self::subscription_boolean_option(params, "create_slot") != Some(false);
        let enabled = connects_to_publisher
            && Self::subscription_boolean_option(params, "enabled") != Some(false);
        let slot_name = match Self::subscription_option(params, "slot_name") {
            Some(value) if value.eq_ignore_ascii_case("none") => None,
            Some(value) => Some(value.to_string()),
            None => Some(name.clone()),
        };
        if slot_name.is_none() && (enabled || creates_slot) {
            return MutationResult::conflict(format!(
                "subscription '{}' with slot_name NONE must disable enabled and create_slot",
                name
            ));
        }
        if !self.local.transactions.is_empty() && connects_to_publisher && creates_slot {
            return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
        }
        let mut unique_publications = HashSet::new();
        if !s
            .publications
            .iter()
            .all(|publication| unique_publications.insert(publication))
        {
            return MutationResult::conflict(format!(
                "subscription '{}' lists the same publication more than once",
                name
            ));
        }
        self.snapshot_subscription(&name);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let generation = self.local.generation_counter;

        if connects_to_publisher {
            self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        }

        let owner = self
            .local
            .current_role_known
            .then(|| self.local.current_role.clone());
        self.local.subscription_baseline_names.remove(&name);
        self.local.subscriptions.insert(
            name.clone(),
            crate::_internal::model::replication::SubscriptionOverlay::Present(
                crate::_internal::model::replication::SubscriptionState {
                    name,
                    owner,
                    connection: s.connection.clone(),
                    publications: s.publications.clone(),
                    params: s.params.clone(),
                    enabled,
                    slot_name,
                    generation,
                },
            ),
        );
        MutationResult::Applied
    }

    /// Apply ALTER SUBSCRIPTION changes. Publication refreshes cannot run in a
    /// transaction, and slot, failover, or two-phase changes require the
    /// subscription to be disabled first.
    pub(super) fn apply_alter_subscription(
        &mut self,
        s: &AlterSubscriptionMutation,
    ) -> MutationResult {
        match self.subscription_lookup(&s.name) {
            SubscriptionLookup::Present => {}
            SubscriptionLookup::Tombstone | SubscriptionLookup::AuthoritativelyAbsent => {
                return MutationResult::conflict(format!(
                    "subscription '{}' does not exist",
                    s.name
                ));
            }
            SubscriptionLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            SubscriptionLookup::WrongKind => {
                unreachable!("subscription names have a dedicated namespace")
            }
        }
        // As with publications, an unknown destination in an incomplete
        // catalog cannot be treated as free for a namespace rename.
        if let crate::_internal::analysis::facts::AlterSubscriptionActionFact::Rename { to } =
            &s.action
        {
            match self.subscription_lookup(to) {
                SubscriptionLookup::Present => {
                    return MutationResult::conflict(format!(
                        "subscription '{}' already exists",
                        to
                    ));
                }
                SubscriptionLookup::Unknown => {
                    return self.unresolved(EvidenceCode::UnknownObjectState);
                }
                SubscriptionLookup::Tombstone
                | SubscriptionLookup::AuthoritativelyAbsent
                | SubscriptionLookup::WrongKind => {}
            }
        }
        if let crate::_internal::analysis::facts::AlterSubscriptionActionFact::OwnerChange(role) =
            &s.action
            && let Some((owner, known)) = self.role_fact_identity(role)
            && known
            && self.local.roles_known
            && self.present_role(&owner).is_none()
        {
            return MutationResult::conflict(format!("role '{}' does not exist", owner));
        }
        if let Err(result) = self.validate_subscription_options(s.action.params()) {
            return result;
        }
        let existing = match self.local.subscriptions.get(&s.name) {
            Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                subscription,
            )) => subscription,
            _ => unreachable!("subscription existence checked above"),
        };
        let in_transaction = !self.local.transactions.is_empty();
        match &s.action {
            crate::_internal::analysis::facts::AlterSubscriptionActionFact::Publications {
                mode,
                publications,
                params,
            } => {
                // A publication refresh defaults on; only an explicit false skips it.
                if in_transaction
                    && Self::subscription_boolean_option(Some(params), "refresh") != Some(false)
                {
                    return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
                }

                let mut unique = HashSet::new();
                match mode {
                    crate::_internal::analysis::facts::SubscriptionPublicationMode::Set => {
                        if !publications
                            .iter()
                            .all(|publication| unique.insert(publication))
                        {
                            return MutationResult::conflict(format!(
                                "subscription '{}' lists the same publication more than once",
                                s.name
                            ));
                        }
                    }
                    crate::_internal::analysis::facts::SubscriptionPublicationMode::Add => {
                        for publication in publications {
                            if !unique.insert(publication)
                                || existing.publications.contains(publication)
                            {
                                return MutationResult::conflict(format!(
                                    "subscription '{}' already includes publication '{}'",
                                    s.name, publication
                                ));
                            }
                        }
                    }
                    crate::_internal::analysis::facts::SubscriptionPublicationMode::Drop => {
                        for publication in publications {
                            if !unique.insert(publication)
                                || !existing.publications.contains(publication)
                            {
                                return MutationResult::conflict(format!(
                                    "subscription '{}' does not include publication '{}'",
                                    s.name, publication
                                ));
                            }
                        }
                    }
                }
            }
            crate::_internal::analysis::facts::AlterSubscriptionActionFact::RefreshPublication(
                _,
            ) if in_transaction => {
                return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
            }
            crate::_internal::analysis::facts::AlterSubscriptionActionFact::SetOptions(options) => {
                if existing.enabled
                    && options
                        .iter()
                        .any(|option| option.name.eq_ignore_ascii_case("slot_name"))
                {
                    return MutationResult::conflict(format!(
                        "subscription '{}' must be disabled before changing slot_name",
                        s.name
                    ));
                }
                let changes_failover_or_two_phase = options.iter().any(|option| {
                    option.name.eq_ignore_ascii_case("failover")
                        || option.name.eq_ignore_ascii_case("two_phase")
                });
                if changes_failover_or_two_phase && existing.enabled {
                    return MutationResult::conflict(format!(
                        "subscription '{}' must be disabled before changing failover or two_phase",
                        s.name
                    ));
                }
                let forbidden_in_transaction = options.iter().any(|option| {
                    option.name.eq_ignore_ascii_case("failover")
                        || (option.name.eq_ignore_ascii_case("two_phase")
                            && Self::postgres_boolean(option.value.as_deref().unwrap_or("true"))
                                == Some(false))
                });
                if in_transaction && forbidden_in_transaction {
                    return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
                }
            }
            crate::_internal::analysis::facts::AlterSubscriptionActionFact::SetEnabled(true)
                if existing.slot_name.is_none() =>
            {
                return MutationResult::conflict(format!(
                    "subscription '{}' cannot be enabled without a slot_name",
                    s.name
                ));
            }
            _ => {}
        }
        use crate::_internal::analysis::facts::{
            AlterSubscriptionActionFact, SubscriptionPublicationMode,
        };
        match &s.action {
            AlterSubscriptionActionFact::SetServer(server) => {
                if self.pg_version().num().is_some_and(|v| v < 190_000) {
                    return MutationResult::conflict(
                        "ALTER SUBSCRIPTION ... SERVER requires PostgreSQL 19 or later".to_string(),
                    );
                }
                if let Some(server_name) = server
                    && self.local.foreign_servers_authoritative
                    && !self.local.foreign_servers.contains_key(server_name)
                {
                    return MutationResult::conflict(format!(
                        "server \"{server_name}\" does not exist"
                    ));
                }
            }
            AlterSubscriptionActionFact::RefreshSequences
                if self.pg_version().num().is_some_and(|v| v < 190_000) =>
            {
                return MutationResult::conflict(
                    "ALTER SUBSCRIPTION ... REFRESH SEQUENCES requires PostgreSQL 19 or later"
                        .to_string(),
                );
            }
            _ => {}
        }
        self.snapshot_subscription(&s.name);
        self.snapshot_generation_counter();
        self.local.generation_counter += 1;
        let new_gen = self.local.generation_counter;
        let mut rename_to = None;
        match &s.action {
            AlterSubscriptionActionFact::SetConnection(connection) => {
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                    subscription,
                )) = self.local.subscriptions.get_mut(&s.name)
                {
                    subscription.connection = connection.clone();
                }
            }
            AlterSubscriptionActionFact::SetServer(server) => {
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                    subscription,
                )) = self.local.subscriptions.get_mut(&s.name)
                {
                    subscription.connection =
                        crate::_internal::analysis::facts::ConnectionTarget::Server(server.clone());
                }
                self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
            }
            AlterSubscriptionActionFact::Publications {
                mode,
                publications,
                params,
            } => {
                let refreshes =
                    Self::subscription_boolean_option(Some(params), "refresh") != Some(false);
                if refreshes {
                    self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
                }
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                    subscription,
                )) = self.local.subscriptions.get_mut(&s.name)
                {
                    match mode {
                        SubscriptionPublicationMode::Set => {
                            subscription.publications = publications.clone();
                        }
                        SubscriptionPublicationMode::Add => {
                            subscription
                                .publications
                                .extend(publications.iter().cloned());
                        }
                        SubscriptionPublicationMode::Drop => {
                            subscription
                                .publications
                                .retain(|existing| !publications.contains(existing));
                        }
                    }
                }
            }
            AlterSubscriptionActionFact::RefreshPublication(_) => {
                self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
            }
            AlterSubscriptionActionFact::RefreshSequences => {
                if self.pg_version().num().is_some_and(|v| v < 190_000) {
                    return MutationResult::conflict(
                        "ALTER SUBSCRIPTION ... REFRESH SEQUENCES requires PostgreSQL 19 or later"
                            .to_string(),
                    );
                }
                self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
            }
            AlterSubscriptionActionFact::SetEnabled(enabled) => {
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                    subscription,
                )) = self.local.subscriptions.get_mut(&s.name)
                {
                    subscription.enabled = *enabled;
                }
            }
            AlterSubscriptionActionFact::SetOptions(options) => {
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                    subscription,
                )) = self.local.subscriptions.get_mut(&s.name)
                {
                    for option in options {
                        Self::set_subscription_option(subscription, option);
                        if option.name.eq_ignore_ascii_case("slot_name") {
                            let slot = option.value.as_deref().unwrap_or("true");
                            subscription.slot_name =
                                (!slot.eq_ignore_ascii_case("none")).then(|| slot.to_string());
                        }
                    }
                }
            }
            AlterSubscriptionActionFact::Skip(options) => {
                if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                    subscription,
                )) = self.local.subscriptions.get_mut(&s.name)
                {
                    for option in options {
                        let mut normalized = option.clone();
                        normalized.name = "skip_lsn".to_string();
                        Self::set_subscription_option(subscription, &normalized);
                    }
                }
            }
            AlterSubscriptionActionFact::OwnerChange(role) => {
                if let Some((owner, known)) = self.role_fact_identity(role) {
                    if known {
                        if !self.local.roles_known {
                            self.taint(
                                EvidenceCode::CatalogCoverageIncomplete,
                                EvidenceScope::Chain,
                            );
                        }
                        if let Some(
                            crate::_internal::model::replication::SubscriptionOverlay::Present(
                                subscription,
                            ),
                        ) = self.local.subscriptions.get_mut(&s.name)
                        {
                            subscription.owner = Some(owner);
                        }
                    } else {
                        self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
                        if let Some(
                            crate::_internal::model::replication::SubscriptionOverlay::Present(
                                subscription,
                            ),
                        ) = self.local.subscriptions.get_mut(&s.name)
                        {
                            subscription.owner = None;
                        }
                    }
                } else {
                    self.taint(EvidenceCode::UnresolvedReference, EvidenceScope::Chain);
                    if let Some(
                        crate::_internal::model::replication::SubscriptionOverlay::Present(
                            subscription,
                        ),
                    ) = self.local.subscriptions.get_mut(&s.name)
                    {
                        subscription.owner = None;
                    }
                }
            }
            AlterSubscriptionActionFact::Rename { to } => {
                rename_to = Some(to.clone());
            }
        }

        if let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
            subscription,
        )) = self.local.subscriptions.get_mut(&s.name)
        {
            subscription.generation = new_gen;
        }
        if let Some(to) = rename_to {
            self.snapshot_subscription(&to);
            let Some(crate::_internal::model::replication::SubscriptionOverlay::Present(
                mut subscription,
            )) = self.local.subscriptions.remove(&s.name)
            else {
                unreachable!("subscription existence checked above");
            };
            subscription.name = to.clone();
            if let Some(base) = self.local.subscription_baseline_names.remove(&s.name) {
                self.local
                    .subscription_baseline_names
                    .insert(to.clone(), base);
            }
            self.local.subscriptions.insert(
                to,
                crate::_internal::model::replication::SubscriptionOverlay::Present(subscription),
            );
        }
        MutationResult::Applied
    }

    /// Validates and applies `DROP SUBSCRIPTION`, enforcing PostgreSQL's rule that dropping a subscription
    /// associated with a replication slot cannot run inside a transaction block.
    pub(super) fn apply_drop_subscription(
        &mut self,
        s: &DropSubscriptionMutation,
    ) -> MutationResult {
        let has_slot = match self.subscription_lookup(&s.name) {
            SubscriptionLookup::Present => match self.local.subscriptions.get(&s.name) {
                Some(SubscriptionOverlay::Present(subscription)) => {
                    subscription.slot_name.is_some()
                }
                _ => unreachable!("subscription lookup established presence"),
            },
            SubscriptionLookup::Tombstone => {
                if !s.if_exists {
                    return MutationResult::conflict(format!(
                        "subscription '{}' does not exist",
                        s.name
                    ));
                }
                return MutationResult::NoOp;
            }
            SubscriptionLookup::AuthoritativelyAbsent => {
                if !s.if_exists {
                    return MutationResult::conflict(format!(
                        "subscription '{}' does not exist",
                        s.name
                    ));
                }
                return MutationResult::NoOp;
            }
            SubscriptionLookup::Unknown => {
                return self.unresolved(EvidenceCode::UnknownObjectState);
            }
            SubscriptionLookup::WrongKind => {
                unreachable!("subscription names have a dedicated namespace")
            }
        };
        if has_slot && !self.local.transactions.is_empty() {
            return MutationResult::Conflict(ConflictKind::ConcurrentInTransaction);
        }
        self.taint(EvidenceCode::UnmodeledState, EvidenceScope::Chain);
        self.snapshot_subscription(&s.name);
        self.local.subscription_baseline_names.remove(&s.name);
        self.local.subscriptions.insert(
            s.name.clone(),
            crate::_internal::model::replication::SubscriptionOverlay::Dropped,
        );
        MutationResult::Applied
    }
}

impl AnalysisState {
    pub(super) fn relation_is_in_any_publication(&self, relation_id: &ObjectId) -> bool {
        let resolved_target = self.local.graph.resolve_rename(relation_id);
        if self.local.graph.edges().iter().any(|edge| {
            matches!(edge.kind, DependencyKind::PublicationIncludes { .. })
                && self.local.graph.resolve_rename(&edge.dependent) == resolved_target
        }) {
            return true;
        }
        self.local.publications.values().any(|overlay| {
            let crate::_internal::model::replication::PublicationOverlay::Present(pub_state) =
                overlay
            else {
                return false;
            };
            match &pub_state.scope {
                crate::_internal::analysis::facts::PublicationScope::AllTables { except } => {
                    !except.iter().any(|ex| {
                        crate::_internal::rules::replication::except_entry_matches_table(
                            ex,
                            resolved_target,
                            self.creation_schema().unwrap_or("public"),
                        )
                    })
                }
                crate::_internal::analysis::facts::PublicationScope::Explicit(objects) => {
                    objects.iter().any(|obj| {
                        match obj {
                        crate::_internal::analysis::facts::PublicationObjectFact::Table {
                            name,
                            ..
                        } => self.resolve_relation_id(name) == *resolved_target,
                        crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                            schema, ..
                        } => resolved_target.schema == *schema,
                        _ => false,
                    }
                    })
                }
            }
        })
    }

    pub(super) fn trigger_key(table_id: &ObjectId, name: &str) -> ObjectId {
        // PostgreSQL identifiers cannot contain NUL, so this is an unambiguous
        // internal composite key while keeping the public cache representation
        // as the trigger's actual name.
        ObjectId::new(&table_id.schema, format!("{}\0{name}", table_id.name))
    }

    pub(super) fn publication_object_key(
        &self,
        object: &crate::_internal::analysis::facts::PublicationObjectFact,
    ) -> String {
        match object {
            crate::_internal::analysis::facts::PublicationObjectFact::Table { name, .. } => {
                format!("table\0{}", self.resolve_relation_id(name))
            }
            crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                schema,
                ..
            } => {
                format!("schema\0{schema}")
            }
            crate::_internal::analysis::facts::PublicationObjectFact::CurrentSchemaShorthand => {
                format!(
                    "schema\0{}",
                    self.local
                        .search_path
                        .first()
                        .and_then(SearchPathEntry::name)
                        .unwrap_or("public")
                )
            }
            crate::_internal::analysis::facts::PublicationObjectFact::Unknown => {
                "unknown".to_string()
            }
        }
    }

    /// Recover squawk's misparse of `CREATE PUBLICATION ... FOR TABLES IN
    /// SCHEMA s1, s2, ...`: the parser wraps every schema after the first as a
    /// bare (unqualified) `Table`.  When a schema-scoped object is already
    /// present and a following bare table names an actual schema, PostgreSQL
    /// intends a schema-scoped object, so coerce it back.
    pub(super) fn normalize_publication_scope(
        &self,
        scope: &crate::_internal::analysis::facts::PublicationScope,
    ) -> crate::_internal::analysis::facts::PublicationScope {
        use crate::_internal::analysis::facts::{PublicationObjectFact, PublicationScope};
        let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) = scope else {
            return scope.clone();
        };
        let mut normalized: Vec<PublicationObjectFact> = Vec::new();
        for object in objects {
            if let PublicationObjectFact::Table {
                name,
                include_partitions: false,
                columns: None,
                row_filter: None,
                ..
            } = object
                && name.schema.is_none()
                && normalized
                    .iter()
                    .any(|prior| matches!(prior, PublicationObjectFact::SchemaTables { .. }))
                && self.schema_is_present(&name.name.text)
            {
                normalized.push(PublicationObjectFact::SchemaTables {
                    schema: name.name.text.clone(),
                    row_filter: None,
                });
                continue;
            }
            if let PublicationObjectFact::Table {
                name,
                only,
                include_partitions,
                columns,
                row_filter,
            } = object
            {
                let tid = self.resolve_relation_id(name);
                let is_partitioned = matches!(
                    self.local.relations.get(&tid),
                    Some(crate::_internal::model::relation::RelationOverlay::Present(rel))
                        if rel.partition_type.is_some()
                );
                normalized.push(PublicationObjectFact::Table {
                    name: name.clone(),
                    only: if is_partitioned { false } else { *only },
                    include_partitions: if is_partitioned {
                        true
                    } else {
                        *include_partitions
                    },
                    columns: columns.clone(),
                    row_filter: row_filter.clone(),
                });
            } else {
                normalized.push(object.clone());
            }
        }
        PublicationScope::Explicit(normalized)
    }

    pub(super) fn sync_publication_rel_columns(
        &mut self,
        publication_name: &str,
        scope: &crate::_internal::analysis::facts::PublicationScope,
        preserve_existing_on_none: bool,
    ) {
        use crate::_internal::analysis::facts::{
            PublicationObjectFact, PublicationRowFilter, PublicationScope,
        };
        self.snapshot_publication_rel_columns();
        let prev_for_pub: std::collections::HashMap<ObjectId, std::collections::BTreeSet<String>> =
            self.local
                .publication_rel_columns
                .iter()
                .filter(|((pub_name, _), _)| pub_name == publication_name)
                .map(|((_, tid), cols)| (tid.clone(), cols.clone()))
                .collect();
        self.local
            .publication_rel_columns
            .retain(|(pub_name, _), _| pub_name != publication_name);
        if let PublicationScope::Explicit(objects) = scope {
            for object in objects {
                if let PublicationObjectFact::Table {
                    name,
                    columns,
                    row_filter,
                    ..
                } = object
                {
                    let table_id = self.resolve_relation_id(name);
                    let mut cols = std::collections::BTreeSet::new();
                    if let Some(col_list) = columns {
                        cols.extend(col_list.iter().cloned());
                    }
                    match row_filter {
                        Some(PublicationRowFilter::Parsed(ir)) => {
                            Self::collect_expr_ir_columns(ir, &table_id.name, &mut cols);
                        }
                        Some(PublicationRowFilter::CatalogSql(sql)) => {
                            if let Some(ir) =
                                crate::_internal::analysis::expr_visitor::ExprVisitor::parse_expression_preserving_partials(sql)
                            {
                                Self::collect_expr_ir_columns(&ir, &table_id.name, &mut cols);
                            }
                            // Preserve authoritative pg_depend-hydrated columns when CatalogSql
                            // contains expressions our partial parser cannot fully decompose.
                            if let Some(prev) = prev_for_pub.get(&table_id) {
                                cols.extend(prev.iter().cloned());
                            }
                        }
                        None => {
                            // Preserve hydrated pg_depend dependencies for untouched tables
                            // during ADD/DROP, but clear them on SET TABLE which replaces the spec.
                            if preserve_existing_on_none
                                && columns.is_none()
                                && let Some(prev) = prev_for_pub.get(&table_id)
                            {
                                cols.extend(prev.iter().cloned());
                            }
                        }
                    }
                    if !cols.is_empty() {
                        self.local
                            .publication_rel_columns
                            .insert((publication_name.to_string(), table_id), cols);
                    }
                }
            }
        }
    }

    pub(super) fn replace_publication_edges(
        &mut self,
        publication_name: &str,
        scope: &crate::_internal::analysis::facts::PublicationScope,
        preserve_existing_on_none: bool,
    ) {
        self.sync_publication_rel_columns(publication_name, scope, preserve_existing_on_none);
        self.snapshot_graph_full();
        self.local.graph.retain_edges(|edge| {
            !matches!(
                &edge.kind,
                DependencyKind::PublicationIncludes { publication_name: name }
                    if name == publication_name
            )
        });
        if let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) = scope {
            for object in objects {
                if let crate::_internal::analysis::facts::PublicationObjectFact::Table {
                    name,
                    ..
                } = object
                {
                    self.local.graph.add_edge(DependencyEdge::new(
                        self.resolve_relation_id(name),
                        ObjectId::new("public", publication_name),
                        DependencyKind::PublicationIncludes {
                            publication_name: publication_name.to_string(),
                        },
                    ));
                }
            }
        }
    }

    /// Validate explicit publication objects, tainting when absence is unproven.
    pub(super) fn validate_publication_scope(
        &mut self,
        scope: &crate::_internal::analysis::facts::PublicationScope,
    ) -> Result<(), String> {
        let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) = scope else {
            return Ok(());
        };
        let mut object_keys = HashSet::new();
        for object in objects {
            if !object_keys.insert(self.publication_object_key(object)) {
                return Err("publication contains the same object more than once".to_string());
            }
            match object {
                crate::_internal::analysis::facts::PublicationObjectFact::Table {
                    name,
                    columns,
                    row_filter,
                    ..
                } => {
                    let id = self.resolve_relation_id(name);
                    match self.local.relations.get(&id) {
                        Some(RelationOverlay::Present(relation))
                            if relation.kind == RelationKind::Table
                                && relation.persistence == Persistence::Permanent =>
                        {
                            if let Some(columns) = columns {
                                let mut seen = HashSet::new();
                                for column in columns {
                                    if !seen.insert(column) {
                                        return Err(format!(
                                            "publication lists column '{}' more than once for '{}'",
                                            column, id
                                        ));
                                    }
                                    if !relation.has_column(column) {
                                        return Err(format!(
                                            "publication column '{}.{}' does not exist",
                                            id, column
                                        ));
                                    }
                                    let allows_stored_generated =
                                        self.pg_version().num().is_some_and(|v| v >= 180_000);
                                    if let Some(gen_col) = relation.generated_columns.get(column) {
                                        if !(allows_stored_generated
                                            && gen_col.kind
                                                == crate::_internal::model::relation::GeneratedColumnKind::Stored)
                                        {
                                            return Err(format!(
                                                "cannot use generated column \"{column}\" in publication column list for \"{id}\""
                                            ));
                                        }
                                    } else if relation
                                        .get_column(column)
                                        .is_some_and(|c| c.generated == Some(true))
                                        && !allows_stored_generated
                                    {
                                        return Err(format!(
                                            "cannot use generated column \"{column}\" in publication column list for \"{id}\""
                                        ));
                                    }
                                }
                            }
                        }
                        Some(RelationOverlay::Present(_)) => {
                            return Err(format!(
                                "publication target '{}' is not a permanent table",
                                id
                            ));
                        }
                        Some(RelationOverlay::Dropped) => {
                            return Err(format!("publication table '{}' does not exist", id));
                        }
                        None if self.baseline_covers_family_object(
                            &id,
                            crate::_internal::db::cache::CatalogFamily::Relations,
                        ) =>
                        {
                            return Err(format!("publication table '{}' does not exist", id));
                        }
                        None => {
                            self.taint(
                                EvidenceCode::CatalogCoverageIncomplete,
                                EvidenceScope::Chain,
                            );
                        }
                    }
                    if let Some(crate::_internal::analysis::facts::PublicationRowFilter::Parsed(
                        expr,
                    )) = row_filter
                    {
                        if matches!(
                            expr,
                            crate::_internal::analysis::expr_ir::ExprIr::Sentinel(s)
                                if s.contains("subquery")
                        ) {
                            return Err(
                                "invalid publication WHERE expression: subquery is not allowed"
                                    .to_string(),
                            );
                        }
                        if expr.calls_non_immutable_builtin() {
                            return Err(
                                "invalid publication WHERE expression: functions in publication WHERE expressions must be built-in immutable functions"
                                    .to_string(),
                            );
                        }
                        for routine_ref in expr.extract_routine_refs() {
                            let is_non_catalog_qualified = routine_ref
                                .name
                                .schema
                                .as_ref()
                                .is_some_and(|s| !s.resolve().eq_ignore_ascii_case("pg_catalog"));
                            let routine_name = routine_ref.name.name.resolve();
                            let matches_user_function = routine_ref.name.schema.is_none()
                                && self.local.functions.values().any(|ov| {
                                    matches!(
                                        ov,
                                        crate::_internal::model::function::FunctionOverlay::Present(
                                            f
                                        ) if f.bare_name().eq_ignore_ascii_case(&routine_name)
                                            && !f.id.schema.eq_ignore_ascii_case("pg_catalog")
                                    )
                                });
                            if is_non_catalog_qualified || matches_user_function {
                                return Err(format!(
                                    "invalid publication WHERE expression: user-defined function '{}' is not allowed",
                                    routine_name
                                ));
                            }
                        }
                    }
                }
                crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables { schema, .. } => {
                    if !self.schema_is_present(schema) {
                        if self.schema_absence_is_authoritative(schema) {
                            return Err(format!("publication schema '{}' does not exist", schema));
                        }
                        self.taint(
                            EvidenceCode::CatalogCoverageIncomplete,
                            EvidenceScope::Chain,
                        );
                    }
                }
                crate::_internal::analysis::facts::PublicationObjectFact::CurrentSchemaShorthand => {
                    self.taint(
                        EvidenceCode::CatalogCoverageIncomplete,
                        EvidenceScope::Chain,
                    );
                }
                crate::_internal::analysis::facts::PublicationObjectFact::Unknown => {
                    self.taint(EvidenceCode::UnsupportedSemantics, EvidenceScope::Chain);
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when a publication scope includes schemas or tables whose inheritance/partition
    /// hierarchy is not completely known in the synchronized catalog cache.
    pub(super) fn publication_scope_needs_inheritance_knowledge(
        &self,
        scope: &crate::_internal::analysis::facts::PublicationScope,
    ) -> bool {
        let schema_has_complete_inheritance = |schema: &str| {
            let scope_id = ObjectId::new(schema, "");
            self.baseline_covers_family_object(
                &scope_id,
                crate::_internal::db::cache::CatalogFamily::Relations,
            ) && self.baseline_covers_family_object(
                &scope_id,
                crate::_internal::db::cache::CatalogFamily::Inheritance,
            )
        };
        match scope {
            crate::_internal::analysis::facts::PublicationScope::AllTables { .. } => {
                !self.baseline_available
                    || !matches!(
                        self.baseline_coverage.schema_scope,
                        crate::_internal::db::cache::SchemaCoverage::AllNonSystem
                    )
                    || !self
                        .baseline_coverage
                        .has(crate::_internal::db::cache::CatalogFamily::Relations)
                    || !self
                        .baseline_coverage
                        .has(crate::_internal::db::cache::CatalogFamily::Inheritance)
            }
            crate::_internal::analysis::facts::PublicationScope::Explicit(objects) => {
                objects.iter().any(|object| match object {
                    crate::_internal::analysis::facts::PublicationObjectFact::Table {
                        name,
                        only,
                        include_partitions,
                        ..
                    } if !only || *include_partitions => {
                        let id = self.resolve_relation_id(name);
                        let is_local = matches!(
                            self.local.relations.get(&id),
                            Some(RelationOverlay::Present(relation)) if relation.generation > 0
                        );
                        !is_local && !schema_has_complete_inheritance(&id.schema)
                    }
                    crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                        schema,
                        ..
                    } => !schema_has_complete_inheritance(schema),
                    crate::_internal::analysis::facts::PublicationObjectFact::CurrentSchemaShorthand => self
                        .local
                        .search_path
                        .first()
                        .and_then(SearchPathEntry::name)
                        .is_none_or(|schema| !schema_has_complete_inheritance(schema)),
                    crate::_internal::analysis::facts::PublicationObjectFact::Unknown => false,
                    _ => false,
                })
            }
        }
    }

    pub(super) fn taint_inheritance_sensitive_publication_scope(
        &mut self,
        scope: &crate::_internal::analysis::facts::PublicationScope,
    ) {
        if self.publication_scope_needs_inheritance_knowledge(scope) {
            self.taint(
                EvidenceCode::CatalogCoverageIncomplete,
                EvidenceScope::Chain,
            );
        }
    }

    pub(super) fn subscription_option<'a>(
        params: Option<&'a [crate::_internal::analysis::facts::AttributeFact]>,
        name: &str,
    ) -> Option<&'a str> {
        params?
            .iter()
            .rev()
            .find(|param| param.name.eq_ignore_ascii_case(name))
            .and_then(|param| param.value.as_deref())
    }

    /// Whether `value` is a value `parse_bool` accepts.
    ///
    /// PostgreSQL compares against `true` and `false` with
    /// `pg_strncasecmp`, which a caller reaches only after trimming, so this
    /// trims too. A prefix matches only when it is unambiguous, except that
    /// `on` and `off` both need at least two characters because a bare `o`
    /// matches neither uniquely. `1` and `0` are accepted whole and never as a
    /// prefix.
    pub(crate) fn postgres_boolean(value: &str) -> Option<bool> {
        let candidate = value.trim().to_ascii_lowercase();
        if candidate.is_empty() {
            return None;
        }
        if candidate == "1" {
            return Some(true);
        }
        if candidate == "0" {
            return Some(false);
        }
        if candidate == "o" {
            return None;
        }
        let mut matched = None;
        for (spelling, parsed) in [
            ("true", true),
            ("yes", true),
            ("on", true),
            ("false", false),
            ("no", false),
            ("off", false),
        ] {
            if spelling.starts_with(&candidate) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(parsed);
            }
        }
        matched
    }

    /// Whether `value` is a value `parse_bool` accepts, for the reloption model.
    pub(crate) fn reloption_parses_bool(value: &str) -> bool {
        Self::postgres_boolean(value).is_some()
    }

    /// Whether `value` is a whole value `defGetBoolean` accepts. Unlike
    /// `parse_bool`, it does not trim or accept prefixes.
    fn def_get_boolean(value: &str) -> Option<bool> {
        match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "on" => Some(true),
            "0" | "false" | "off" => Some(false),
            _ => None,
        }
    }

    pub(super) fn subscription_boolean_option(
        params: Option<&[crate::_internal::analysis::facts::AttributeFact]>,
        name: &str,
    ) -> Option<bool> {
        let option = params?
            .iter()
            .rev()
            .find(|param| param.name.eq_ignore_ascii_case(name))?;
        match option.value.as_deref() {
            Some(value) => Self::def_get_boolean(value),
            None => Some(true),
        }
    }

    /// Checks every subscription parameter against the server that will run it:
    /// the name must be one PostgreSQL knows, the version must have introduced
    /// it, and a boolean option must carry a boolean value.
    pub(super) fn validate_subscription_options(
        &mut self,
        params: Option<&[crate::_internal::analysis::facts::AttributeFact]>,
    ) -> Result<(), MutationResult> {
        let Some(params) = params else {
            return Ok(());
        };
        let version = self.pg_version();
        for option in params {
            let Some(param) = SUBSCRIPTION_PARAMS
                .iter()
                .find(|param| option.name.eq_ignore_ascii_case(param.name))
            else {
                return Err(MutationResult::conflict(format!(
                    "unrecognized parameter \"{}\"",
                    option.name
                )));
            };
            if param.value == SubscriptionValue::Boolean
                && Self::def_get_boolean(option.value.as_deref().unwrap_or("true")).is_none()
            {
                return Err(MutationResult::conflict(format!(
                    "subscription option '{}' requires a PostgreSQL boolean value",
                    option.name
                )));
            }
            let (Some(since), Some(version_num)) = (param.since, version.num()) else {
                // Either every supported release has it, or the server is unknown.
                if version.num().is_none() && param.since.is_some() {
                    self.taint(EvidenceCode::UnknownObjectState, EvidenceScope::Statement);
                }
                continue;
            };
            if version_num < since {
                return Err(MutationResult::conflict(format!(
                    "subscription option '{}' requires PostgreSQL {}",
                    option.name,
                    pg_version_label(since)
                )));
            }
            if param.value == SubscriptionValue::Streaming {
                let value = option.value.as_deref().unwrap_or("true");
                if value.eq_ignore_ascii_case("parallel") {
                    if version_num < 160_000 {
                        return Err(MutationResult::conflict(format!(
                            "subscription option '{}' requires PostgreSQL 16 for \"parallel\"",
                            option.name
                        )));
                    }
                } else if Self::def_get_boolean(value).is_none() {
                    return Err(MutationResult::conflict(format!(
                        "subscription option '{}' requires a PostgreSQL boolean value or \"parallel\"",
                        option.name
                    )));
                }
            }
        }
        Ok(())
    }

    pub(super) fn set_subscription_option(
        subscription: &mut crate::_internal::model::replication::SubscriptionState,
        option: &crate::_internal::analysis::facts::AttributeFact,
    ) {
        let params = subscription.params.get_or_insert_with(Vec::new);
        params.retain(|existing| !existing.name.eq_ignore_ascii_case(&option.name));
        params.push(option.clone());
    }
}
