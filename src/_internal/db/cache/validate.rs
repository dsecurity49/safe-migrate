//! Semantic invariant validation for decoded [`DbCache`] baseline snapshots.
//!
//! Ensures that every deserialized [`ObjectId`], relation, column, constraint, index, sequence,
//! type, routine, role, publication, extension, and dependency edge is well-formed and
//! cross-consistent before the analyzer trusts the cache as an authoritative baseline.

use super::*;

impl DbCache {
    /// Returns a role that participates in a membership cycle, if any.
    fn role_membership_cycle(&self) -> Option<ObjectId> {
        fn visit(
            role_id: &ObjectId,
            roles: &HashMap<ObjectId, RoleState>,
            visiting: &mut HashSet<ObjectId>,
            visited: &mut HashSet<ObjectId>,
        ) -> Option<ObjectId> {
            if visiting.contains(role_id) {
                return Some(role_id.clone());
            }
            if !visited.insert(role_id.clone()) {
                return None;
            }
            visiting.insert(role_id.clone());
            if let Some(role) = roles.get(role_id) {
                for parent in &role.member_of {
                    if let Some(cycle) = visit(parent, roles, visiting, visited) {
                        return Some(cycle);
                    }
                }
            }
            visiting.remove(role_id);
            None
        }
        let mut visiting = HashSet::new();
        let mut visited = HashSet::new();
        self.roles
            .keys()
            .find_map(|role_id| visit(role_id, &self.roles, &mut visiting, &mut visited))
    }

    /// A partition child inherits the parent's identity property but not the
    /// sequence ownership, which stays on the ancestor that owns the sequence.
    fn identity_is_inherited_from_partition_ancestor<'a>(
        &'a self,
        relation: &'a RelationState,
        column: &str,
        partition_parents: &HashMap<&'a ObjectId, Vec<&'a ObjectId>>,
        identity_sequence_counts: &HashMap<(&'a ObjectId, &'a str), usize>,
    ) -> bool {
        let mut pending: Vec<&'a ObjectId> = partition_parents
            .get(&relation.id)
            .cloned()
            .unwrap_or_default();
        let mut visited = HashSet::new();
        while let Some(parent_id) = pending.pop() {
            if !visited.insert(parent_id) {
                continue;
            }
            let Some(parent) = self.relations.get(parent_id) else {
                let omitted_schema = self.metadata.schemas.as_ref().is_some_and(|schemas| {
                    !schemas.iter().any(|schema| schema == &parent_id.schema)
                });
                if omitted_schema {
                    return true;
                }
                continue;
            };
            if parent.identity_columns.contains_key(column)
                && identity_sequence_counts
                    .get(&(parent_id, column))
                    .copied()
                    .unwrap_or(0)
                    > 0
            {
                return true;
            }
            if let Some(grandparents) = partition_parents.get(parent_id) {
                pending.extend(grandparents.iter().copied());
            }
        }
        false
    }

    /// Validate cross-record identity, relationship, and catalog-coverage
    /// Rejects empty, schema-missing, or resolver-inferred object identities at the cache boundary.
    fn validate_role_ref(&self, label: &str, id: &ObjectId) -> Result<(), String> {
        validate_id(label, id, false)?;
        if !self.roles.is_empty() && !self.roles.contains_key(id) {
            return Err(format!(
                "{label} '{}' references a role absent from the synchronized role catalog",
                id.name
            ));
        }
        Ok(())
    }

    /// Validate cross-record identity, relationship, and catalog-coverage
    /// invariants before a cache is used as an authoritative baseline.
    pub(crate) fn validate_semantics(&self) -> Result<(), String> {
        self.validate_metadata_and_coverage()?;
        self.validate_relations_and_columns()?;
        self.validate_routines_types_and_extensions()?;
        self.validate_roles_schemas_sequences_and_replication()?;
        self.validate_role_memberships_and_grantors()?;
        self.validate_constraints_and_indexes()?;
        self.validate_triggers_fks_and_inheritance()?;
        self.validate_catalog_dependency_graphs()?;
        Ok(())
    }

    fn validate_cluster_objects_and_non_table_privileges(&self) -> Result<(), String> {
        if let Some(access_methods) = &self.access_methods {
            if (self.capability_bits & CAPABILITY_ACCESS_METHODS) == 0 {
                return Err(
                    "access_methods populated without CAPABILITY_ACCESS_METHODS bit".to_string(),
                );
            }
            for (key, entry) in access_methods {
                if key.is_empty() || entry.name != *key {
                    return Err(format!(
                        "access_methods entry '{}' has empty or mismatched name '{}'",
                        key, entry.name
                    ));
                }
            }
        }
        if let Some(tablespaces) = &self.tablespaces {
            if (self.capability_bits & CAPABILITY_TABLESPACES) == 0 {
                return Err("tablespaces populated without CAPABILITY_TABLESPACES bit".to_string());
            }
            for (key, entry) in tablespaces {
                if key.is_empty() || entry.name != *key {
                    return Err(format!(
                        "tablespaces entry '{}' has empty or mismatched name '{}'",
                        key, entry.name
                    ));
                }
            }
        }
        if let Some(event_triggers) = &self.event_triggers {
            if (self.capability_bits & CAPABILITY_EVENT_TRIGGERS) == 0 {
                return Err(
                    "event_triggers populated without CAPABILITY_EVENT_TRIGGERS bit".to_string(),
                );
            }
            for (key, entry) in event_triggers {
                if key.is_empty() || entry.name != *key {
                    return Err(format!(
                        "event_triggers entry '{}' has empty or mismatched name '{}'",
                        key, entry.name
                    ));
                }
                if entry.event.is_empty() {
                    return Err(format!(
                        "event_triggers entry '{}' has empty event or handler identity",
                        key
                    ));
                }
                validate_id("event trigger handler identity", &entry.function_id, true)?;
                if !matches!(entry.enabled, 'O' | 'D' | 'R' | 'A') {
                    return Err(format!(
                        "event_triggers entry '{}' has invalid enabled mode '{}'",
                        key, entry.enabled
                    ));
                }
            }
        }
        if let Some(default_acls) = &self.default_acls {
            if (self.capability_bits & CAPABILITY_DEFAULT_ACLS) == 0 {
                return Err(
                    "default_acls populated without CAPABILITY_DEFAULT_ACLS bit".to_string()
                );
            }
            for entry in default_acls {
                if entry.role.is_empty()
                    || entry.grantee.is_empty()
                    || entry.grantor.is_empty()
                    || entry.privilege.is_empty()
                {
                    return Err(
                        "default_acls contains an entry with empty identity or privilege"
                            .to_string(),
                    );
                }
                if !matches!(entry.objtype, 'r' | 'S' | 'f' | 'T' | 'n' | 'L') {
                    return Err(format!(
                        "default_acls entry has invalid objtype '{}'",
                        entry.objtype
                    ));
                }
            }
        }
        let has_non_table_privs = !self.schema_privileges.is_empty()
            || !self.function_privileges.is_empty()
            || !self.type_privileges.is_empty()
            || !self.sequence_privileges.is_empty();
        if has_non_table_privs && (self.capability_bits & CAPABILITY_NON_TABLE_PRIVILEGES) == 0 {
            return Err(
                "non-table privileges populated without CAPABILITY_NON_TABLE_PRIVILEGES bit"
                    .to_string(),
            );
        }
        if self.schema_privileges.keys().any(String::is_empty) {
            return Err("non-table privileges contain an empty object key".to_string());
        }
        for id in self.function_privileges.keys() {
            validate_id("function privilege key", id, true)?;
        }
        for id in self.type_privileges.keys() {
            validate_id("type privilege key", id, true)?;
        }
        for id in self.sequence_privileges.keys() {
            validate_id("sequence privilege key", id, true)?;
        }
        if (self.foreign_data_wrappers.is_some()
            || self.foreign_servers.is_some()
            || self.user_mappings.is_some())
            && (self.capability_bits & CAPABILITY_FDW) == 0
        {
            return Err("FDW catalog fields populated without CAPABILITY_FDW bit".to_string());
        }
        if (self.languages.is_some()
            || self.transforms.is_some()
            || self.operators.is_some()
            || self.opfamilies.is_some()
            || self.conversions.is_some()
            || self.ts_parsers.is_some()
            || self.ts_templates.is_some()
            || self.ts_dicts.is_some()
            || self.ts_configs.is_some()
            || self.view_operator_deps.is_some())
            && (self.capability_bits & CAPABILITY_EXTENSIBILITY) == 0
        {
            return Err(
                "extensibility catalog fields populated without CAPABILITY_EXTENSIBILITY bit"
                    .to_string(),
            );
        }
        if let Some(langs) = &self.languages {
            for (key, entry) in langs {
                if key.is_empty() || entry.name != *key {
                    return Err(format!(
                        "languages entry '{}' has empty or mismatched name",
                        key
                    ));
                }
            }
        }
        if let Some(transforms) = &self.transforms {
            for ((type_id, lang), entry) in transforms {
                validate_id("transform type identity", type_id, true)?;
                if lang.is_empty() || entry.type_id != *type_id || entry.language != *lang {
                    return Err(format!(
                        "transforms entry ({}, {}) is malformed",
                        type_id, lang
                    ));
                }
                if let Some(langs) = &self.languages
                    && !langs.contains_key(lang)
                {
                    return Err(format!(
                        "transform for {} references missing language '{}'",
                        type_id, lang
                    ));
                }
            }
        }
        if let Some(ops) = &self.operators {
            for ((schema, name, left, right), entry) in ops {
                if schema.is_empty()
                    || name.is_empty()
                    || entry.schema != *schema
                    || entry.name != *name
                    || entry.left_type != *left
                    || entry.right_type != *right
                {
                    return Err(format!(
                        "operators entry '{}.{}' is malformed",
                        schema, name
                    ));
                }
            }
        }
        if let Some(opfs) = &self.opfamilies {
            for ((schema, name, method), entry) in opfs {
                if schema.is_empty()
                    || name.is_empty()
                    || method.is_empty()
                    || entry.schema != *schema
                    || entry.name != *name
                    || entry.method != *method
                {
                    return Err(format!(
                        "opfamilies entry '{}.{}' ({}) is malformed",
                        schema, name, method
                    ));
                }
            }
        }
        if let Some(convs) = &self.conversions {
            for (id, entry) in convs {
                validate_id("conversion identity", id, true)?;
                if entry.schema != id.schema || entry.name != id.name {
                    return Err(format!("conversions entry '{}' is malformed", id));
                }
            }
        }
        if let Some(parsers) = &self.ts_parsers {
            for (id, entry) in parsers {
                validate_id("text search parser identity", id, true)?;
                if entry.schema != id.schema || entry.name != id.name {
                    return Err(format!("ts_parsers entry '{}' is malformed", id));
                }
            }
        }
        if let Some(tmpls) = &self.ts_templates {
            for (id, entry) in tmpls {
                validate_id("text search template identity", id, true)?;
                if entry.schema != id.schema || entry.name != id.name {
                    return Err(format!("ts_templates entry '{}' is malformed", id));
                }
            }
        }
        if let Some(dicts) = &self.ts_dicts {
            for (id, entry) in dicts {
                validate_id("text search dictionary identity", id, true)?;
                if entry.name != id.name || entry.schema != id.schema {
                    return Err(format!("ts_dicts entry '{}' is malformed", id));
                }
                if let Some(tmpls) = &self.ts_templates
                    && !tmpls.contains_key(&entry.template)
                {
                    return Err(format!(
                        "text search dictionary '{}' references missing template '{}'",
                        id, entry.template
                    ));
                }
            }
        }
        if let Some(cfgs) = &self.ts_configs {
            for (id, entry) in cfgs {
                validate_id("text search configuration identity", id, true)?;
                if entry.name != id.name || entry.schema != id.schema {
                    return Err(format!("ts_configs entry '{}' is malformed", id));
                }
                if let Some(parsers) = &self.ts_parsers
                    && !parsers.contains_key(&entry.parser)
                {
                    return Err(format!(
                        "text search configuration '{}' references missing parser '{}'",
                        id, entry.parser
                    ));
                }
                if let Some(dicts) = &self.ts_dicts {
                    for dict_id in &entry.dictionaries {
                        if !dicts.contains_key(dict_id) {
                            return Err(format!(
                                "text search configuration '{}' references missing dictionary '{}'",
                                id, dict_id
                            ));
                        }
                    }
                }
            }
        }
        if let Some(view_ops) = &self.view_operator_deps {
            for (view_id, ops) in view_ops {
                validate_id("view operator dependency view identity", view_id, true)?;
                if let Some(operators) = &self.operators {
                    for op_key in ops {
                        if !operators.contains_key(op_key) {
                            return Err(format!(
                                "view '{}' references missing operator '{}.{}'",
                                view_id, op_key.0, op_key.1
                            ));
                        }
                    }
                }
            }
        }
        if let Some(fdws) = &self.foreign_data_wrappers {
            for (key, entry) in fdws {
                if key.is_empty() || entry.name != *key {
                    return Err(format!(
                        "foreign_data_wrappers entry '{}' has empty or mismatched name '{}'",
                        key, entry.name
                    ));
                }
                if let Some(handler) = &entry.handler {
                    validate_id("foreign-data wrapper handler identity", handler, true)?;
                }
                if let Some(validator) = &entry.validator {
                    validate_id("foreign-data wrapper validator identity", validator, true)?;
                }
                if let Some(connection_handler) = &entry.connection_handler {
                    validate_id(
                        "foreign-data wrapper connection handler identity",
                        connection_handler,
                        true,
                    )?;
                }
            }
        }
        if let Some(servers) = &self.foreign_servers {
            for (key, entry) in servers {
                if key.is_empty() || entry.name != *key || entry.fdw_name.is_empty() {
                    return Err(format!(
                        "foreign_servers entry '{}' has empty or mismatched name/fdw",
                        key
                    ));
                }
                if let Some(fdws) = &self.foreign_data_wrappers
                    && !fdws.contains_key(&entry.fdw_name)
                {
                    return Err(format!(
                        "foreign server '{}' references missing foreign-data wrapper '{}'",
                        key, entry.fdw_name
                    ));
                }
            }
        }
        if let Some(mappings) = &self.user_mappings {
            for (role, server_name) in mappings {
                if role.is_empty() || server_name.is_empty() {
                    return Err(
                        "user_mappings contains an empty role or server identity".to_string()
                    );
                }
                if let Some(servers) = &self.foreign_servers
                    && !servers.contains_key(server_name)
                {
                    return Err(format!(
                        "user mapping for '{}' references missing foreign server '{}'",
                        role, server_name
                    ));
                }
            }
        }
        for (rel_id, rel) in &self.relations {
            if let Some(srv) = &rel.foreign_server {
                if srv.is_empty() {
                    return Err(format!(
                        "relation '{}' has an empty foreign_server identity",
                        rel_id
                    ));
                }
                if rel.kind != RelationKind::ForeignTable {
                    return Err(format!(
                        "non-foreign relation '{}' cannot carry foreign_server '{}'",
                        rel_id, srv
                    ));
                }
                if let Some(servers) = &self.foreign_servers
                    && !servers.contains_key(srv)
                {
                    return Err(format!(
                        "foreign table '{}' references missing foreign server '{}'",
                        rel_id, srv
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates PostgreSQL version support, schema scope metadata, search path,
    /// required catalog-family coverage, and scoped external dependency edges.
    fn validate_metadata_and_coverage(&self) -> Result<(), String> {
        if self.pg_version_num.is_some_and(|version| {
            !crate::_internal::db::cache::is_supported_postgres_version(version)
        }) {
            return Err("This cache was synchronized from an unsupported PostgreSQL version; PostgreSQL 14 through 19 is required".to_string());
        }

        if let Some(schemas) = &self.metadata.schemas {
            let mut seen = HashSet::new();
            for schema in schemas {
                if schema.is_empty() {
                    return Err("cache schema scope contains an empty schema identity".to_string());
                }
                if !seen.insert(schema) {
                    return Err(format!(
                        "cache schema scope contains duplicate schema '{}'",
                        schema
                    ));
                }
            }
        }
        for (label, value) in [
            ("source database", self.metadata.source_database.as_deref()),
            ("source role", self.metadata.source_role.as_deref()),
            (
                "source session role",
                self.metadata.source_session_role.as_deref(),
            ),
        ] {
            if value.is_some_and(str::is_empty) {
                return Err(format!("cache metadata contains an empty {label} identity"));
            }
        }
        if let Some(template) = &self.metadata.source_search_path
            && template.iter().any(String::is_empty)
        {
            return Err(
                "cache metadata source search path contains an empty schema identity".to_string(),
            );
        }
        if let Some(existing) = &self.metadata.source_existing_schemas
            && existing.iter().any(String::is_empty)
        {
            return Err(
                "cache metadata source existing schemas contain an empty schema identity"
                    .to_string(),
            );
        }
        let mut search_path = HashSet::new();
        for ((pub_name, table_id), cols) in &self.publication_rel_columns {
            if pub_name.is_empty() {
                return Err(
                    "publication_rel_columns contains an empty publication name".to_string()
                );
            }
            validate_id("publication_rel_columns table identity", table_id, true)?;
            if cols.is_empty() || cols.iter().any(String::is_empty) {
                return Err(format!(
                    "publication_rel_columns for '{}.{}' contains an empty column set or name",
                    pub_name, table_id
                ));
            }
            if !self.publications.contains_key(pub_name) {
                return Err(format!(
                    "publication_rel_columns references unknown publication '{}'",
                    pub_name
                ));
            }
        }
        let mut seen_slot_names = HashSet::new();
        for slot in &self.logical_replication_slots {
            if slot.slot_name.is_empty() || slot.plugin.is_empty() || slot.slot_type.is_empty() {
                return Err(
                    "logical_replication_slots contains an entry with an empty slot_name, plugin, or slot_type"
                        .to_string(),
                );
            }
            if slot.slot_type != "logical" {
                return Err(format!(
                    "logical_replication_slots entry '{}' has non-logical slot_type '{}'",
                    slot.slot_name, slot.slot_type
                ));
            }
            if !seen_slot_names.insert(&slot.slot_name) {
                return Err(format!(
                    "logical_replication_slots contains duplicate slot_name '{}'",
                    slot.slot_name
                ));
            }
        }
        for (sub_name, rels) in &self.subscription_relations {
            if sub_name.is_empty() {
                return Err(
                    "subscription_relations contains an empty subscription name".to_string()
                );
            }
            if !self.subscriptions.contains_key(sub_name) {
                return Err(format!(
                    "subscription_relations references unknown subscription '{}'",
                    sub_name
                ));
            }
            let mut seen_sub_rels = HashSet::new();
            for rel in rels {
                validate_id("subscription_relations target", &rel.relation, true)?;
                if !matches!(rel.state.as_str(), "i" | "d" | "f" | "s" | "r") {
                    return Err(format!(
                        "subscription_relations for '{}' on '{}' has invalid sync state '{}'",
                        sub_name, rel.relation, rel.state
                    ));
                }
                if !seen_sub_rels.insert(&rel.relation) {
                    return Err(format!(
                        "subscription_relations for '{}' contains duplicate relation '{}'",
                        sub_name, rel.relation
                    ));
                }
            }
        }
        if !self.publication_rel_columns.is_empty()
            && (self.capability_bits & CAPABILITY_PUB_REL_COLUMNS) == 0
        {
            return Err(
                "publication_rel_columns populated without CAPABILITY_PUB_REL_COLUMNS bit"
                    .to_string(),
            );
        }
        if !self.logical_replication_slots.is_empty()
            && (self.capability_bits & CAPABILITY_LOGICAL_SLOTS) == 0
        {
            return Err(
                "logical_replication_slots populated without CAPABILITY_LOGICAL_SLOTS bit"
                    .to_string(),
            );
        }
        if !self.subscription_relations.is_empty()
            && (self.capability_bits & CAPABILITY_SUB_RELS) == 0
        {
            return Err(
                "subscription_relations populated without CAPABILITY_SUB_RELS bit".to_string(),
            );
        }
        if self.server_timezone_is_utc.is_some()
            && (self.capability_bits & CAPABILITY_SERVER_TIMEZONE) == 0
        {
            return Err(
                "server_timezone_is_utc populated without CAPABILITY_SERVER_TIMEZONE bit"
                    .to_string(),
            );
        }
        if self
            .relations
            .values()
            .any(|rel| rel.column_stats.values().any(|s| !s.is_empty()))
            && (self.capability_bits & CAPABILITY_COLUMN_STATS) == 0
        {
            return Err("column_stats populated without CAPABILITY_COLUMN_STATS bit".to_string());
        }
        self.validate_cluster_objects_and_non_table_privileges()?;

        for schema in &self.search_path {
            if schema.is_empty() {
                return Err("cache search path contains an empty schema identity".to_string());
            }
            if !search_path.insert(schema) {
                return Err(format!(
                    "cache search path contains duplicate schema '{}'",
                    schema
                ));
            }
        }
        for family in CatalogFamily::ALL {
            if *family == CatalogFamily::Subscriptions {
                if !self.subscriptions.is_empty() && !self.coverage.has(*family) {
                    return Err(
                        "subscriptions populated without 'subscriptions' catalog coverage"
                            .to_string(),
                    );
                }
                continue;
            }
            if !self.coverage.has(*family) {
                return Err(format!(
                    "Cache coverage is missing the required '{}' catalog family",
                    family.as_str(),
                ));
            }
        }
        let mut seen_edges = HashSet::new();
        for edge in &self.scoped_external_dependencies {
            validate_id("scoped dependency endpoint", &edge.scoped, true)?;
            if !seen_edges.insert(edge.clone()) {
                return Err(format!(
                    "scoped external dependency '{}' appears more than once",
                    edge.scoped
                ));
            }
            if !matches!(self.coverage.schema_scope, SchemaCoverage::Explicit(_)) {
                return Err(format!(
                    "scoped external dependency '{}' requires an explicit schema scope",
                    edge.scoped
                ));
            }
            if !self.coverage.schema_scope.covers(&edge.scoped.schema) {
                return Err(format!(
                    "scoped external dependency '{}' is outside the cache schema scope",
                    edge.scoped
                ));
            }
            let Some(external) = &edge.external else {
                continue;
            };
            validate_id("scoped dependency endpoint", external, true)?;
            if self.coverage.schema_scope.covers(&external.schema) {
                return Err(format!(
                    "scoped external dependency '{}' -> '{}' must not be in the cache schema scope",
                    edge.scoped, external
                ));
            }
        }
        let coverage_scope = self
            .coverage
            .schema_scope
            .explicit_schemas()
            .map(|schemas| schemas.into_iter().collect::<BTreeSet<_>>());
        let metadata_scope = self
            .metadata
            .schemas
            .as_ref()
            .map(|schemas| schemas.iter().cloned().collect::<BTreeSet<_>>());
        if coverage_scope != metadata_scope {
            return Err(
                "Cache schema coverage disagrees with legacy metadata schema scope".to_string(),
            );
        }
        Ok(())
    }

    /// Validates relation identities, column layouts, extended statistics, rules,
    /// inheritance/identity/generated column flags, typed-table layouts, and ACLs.
    fn validate_relations_and_columns(&self) -> Result<(), String> {
        let mut extended_statistics_ids = HashSet::new();
        // 1. Validate relation entries, column metadata, extended statistics, and table privileges.
        for (id, relation) in &self.relations {
            validate_id("relation cache identity", id, true)?;
            validate_id("relation embedded identity", &relation.id, true)?;
            self.validate_role_ref("relation owner identity", &relation.owner)?;
            if id != &relation.id {
                return Err(format!(
                    "relation cache key '{}' disagrees with embedded identity '{}'",
                    id, relation.id
                ));
            }
            if relation.is_populated.is_some()
                && !matches!(relation.kind, RelationKind::MaterializedView)
            {
                return Err(format!(
                    "relation '{}' carries materialized-view population state but is not a materialized view",
                    id
                ));
            }
            for (label, value) in [
                ("tablespace", relation.tablespace.as_deref()),
                ("access method", relation.access_method.as_deref()),
                ("cluster index", relation.cluster_index.as_deref()),
            ] {
                if value.is_some_and(str::is_empty) {
                    return Err(format!("relation '{}' has an empty {label}", id));
                }
            }
            if relation
                .table_options
                .iter()
                .any(|(key, value)| key.is_empty() || value.is_empty())
            {
                return Err(format!("relation '{}' has a malformed table option", id));
            }
            let mut column_names = HashSet::new();
            let mut columns_by_name = HashMap::new();
            for column in &relation.columns {
                if column.name.is_empty() {
                    return Err(format!(
                        "relation '{}' contains a column with an empty identity",
                        id
                    ));
                }
                columns_by_name.insert(column.name.as_str(), column);
                if !column_names.insert(column.name.as_str()) {
                    return Err(format!(
                        "relation '{}' contains duplicate column '{}', which makes lookup ambiguous",
                        id, column.name
                    ));
                }
                if column
                    .options
                    .iter()
                    .any(|(key, value)| key.is_empty() || value.is_empty())
                {
                    return Err(format!(
                        "relation '{}.{}' has a malformed column option",
                        id, column.name
                    ));
                }
            }
            for (statistics_id, statistics) in &relation.extended_statistics {
                validate_id("extended statistics identity", statistics_id, true)?;
                if statistics_id != &statistics.id
                    || !extended_statistics_ids.insert(statistics_id.clone())
                {
                    return Err(format!(
                        "extended statistics '{}' have a duplicate or inconsistent identity",
                        statistics_id
                    ));
                }
                if statistics.kinds.is_empty()
                    || statistics
                        .kinds
                        .iter()
                        .any(|kind| !matches!(kind.as_str(), "d" | "f" | "m" | "e"))
                    || (statistics.columns.is_empty()
                        && statistics.expressions.as_deref().is_none_or(str::is_empty))
                    || statistics
                        .columns
                        .iter()
                        .any(|column| !column_names.contains(column.as_str()))
                    || statistics.target.is_some_and(|target| target < -1)
                {
                    return Err(format!(
                        "extended statistics '{}' contain malformed catalog metadata",
                        statistics_id
                    ));
                }
                if let Some(ref owner) = statistics.owner
                    && (!owner.schema.is_empty() || owner.name.is_empty())
                {
                    return Err(format!(
                        "cache statistics owner for '{}' has invalid owner identity",
                        statistics_id
                    ));
                }
            }
            if relation.rules.keys().any(String::is_empty) {
                return Err(format!("relation '{}' contains an empty rule identity", id));
            }
            for (column, provenance) in &relation.column_inheritance {
                if !column_names.contains(column.as_str())
                    || provenance.parent_count > i32::MAX as u32
                    || (provenance.parent_count == 0 && !provenance.is_local)
                {
                    return Err(format!(
                        "relation '{}' contains invalid inheritance provenance for column '{}'",
                        id, column
                    ));
                }
            }
            for column in relation.identity_columns.keys() {
                let Some(column_state) = columns_by_name.get(column.as_str()).copied() else {
                    return Err(format!(
                        "relation '{}' identifies missing column '{}' as an identity column",
                        id, column
                    ));
                };
                if column_state.generated == Some(true) {
                    return Err(format!(
                        "relation '{}.{}' cannot be both identity and generated",
                        id, column
                    ));
                }
            }
            for (column, generated) in &relation.generated_columns {
                let Some(column_state) = columns_by_name.get(column.as_str()).copied() else {
                    return Err(format!(
                        "relation '{}' identifies missing column '{}' as generated",
                        id, column
                    ));
                };
                if relation.identity_columns.contains_key(column)
                    || column_state.generated == Some(false)
                {
                    return Err(format!(
                        "relation '{}.{}' has inconsistent generated-column metadata",
                        id, column
                    ));
                }
                if generated.expression.as_deref().is_some_and(str::is_empty) {
                    return Err(format!(
                        "relation '{}.{}' has an empty generated expression",
                        id, column
                    ));
                }
            }
            for column in &relation.columns {
                if column.generated == Some(true)
                    && !relation.generated_columns.contains_key(&column.name)
                {
                    return Err(format!(
                        "relation '{}.{}' lacks generated-column metadata",
                        id, column.name
                    ));
                }
            }
            if let Some(type_id) = &relation.of_type {
                validate_id("typed-table composite type identity", type_id, true)?;
                let Some(type_state) = self.types.get(type_id) else {
                    let omitted_schema = self.metadata.schemas.as_ref().is_some_and(|schemas| {
                        !schemas.iter().any(|schema| schema == &type_id.schema)
                    });
                    if omitted_schema {
                        continue;
                    }
                    return Err(format!(
                        "typed table '{}' references missing composite type '{}'",
                        id, type_id
                    ));
                };
                let TypeKind::Composite { fields } = &type_state.kind else {
                    return Err(format!(
                        "typed table '{}' references non-composite type '{}'",
                        id, type_id
                    ));
                };
                let matches_layout = relation.columns.len() == fields.len()
                    && relation.columns.iter().zip(fields).all(|(column, field)| {
                        column.name == field.name
                            && column.data_type.as_deref().is_some_and(|data_type| {
                                data_type
                                    .trim()
                                    .eq_ignore_ascii_case(field.data_type.trim())
                            })
                    });
                if !matches_layout {
                    let table_layout = relation
                        .columns
                        .iter()
                        .map(|column| (&column.name, column.data_type.as_deref()))
                        .collect::<Vec<_>>();
                    return Err(format!(
                        "typed table '{}' does not match composite type '{}' column layout: table={table_layout:?}, composite={fields:?}",
                        id, type_id,
                    ));
                }
            }
            for (grantee, privileges) in &relation.privileges.grants {
                validate_id("relation privilege grantee", grantee, false)?;
                if !grantee.schema.is_empty() {
                    return Err(format!(
                        "relation '{}' privilege grantee '{}' must use the cluster role namespace",
                        id, grantee
                    ));
                }
                if privileges.is_empty() {
                    return Err(format!(
                        "relation '{}' has an empty privilege set for grantee '{}'",
                        id, grantee
                    ));
                }
                if grantee.name != "public" && !self.roles.contains_key(grantee) {
                    return Err(format!(
                        "relation '{}' privilege references missing grantee role '{}'",
                        id, grantee
                    ));
                }
            }
            for ((grantee, privilege), grantors) in &relation.privileges.grantors {
                validate_id("relation privilege provenance grantee", grantee, false)?;
                if !grantee.schema.is_empty() {
                    return Err(format!(
                        "relation '{}' privilege provenance grantee '{}' must use the cluster role namespace",
                        id, grantee
                    ));
                }
                if !relation.privileges.has_privilege(grantee, *privilege) {
                    return Err(format!(
                        "relation '{}' privilege provenance exists without the effective '{}' privilege for '{}'",
                        id,
                        format_args!("{privilege:?}"),
                        grantee
                    ));
                }
                for grantor in grantors {
                    validate_id("relation privilege provenance grantor", grantor, false)?;
                    if !grantor.schema.is_empty() {
                        return Err(format!(
                            "relation '{}' privilege provenance grantor '{}' must use the cluster role namespace",
                            id, grantor
                        ));
                    }
                    if grantor.name != "public" && !self.roles.contains_key(grantor) {
                        return Err(format!(
                            "relation '{}' privilege provenance references missing grantor role '{}'",
                            id, grantor
                        ));
                    }
                }
            }
            for ((grantee, privilege), grantors) in &relation.privileges.grant_option_grantors {
                validate_id("relation grant-option provenance grantee", grantee, false)?;
                if !relation.privileges.has_grant_option(grantee, *privilege) {
                    return Err(format!(
                        "relation '{}' grant-option provenance exists without the grant option for '{}'",
                        id, grantee
                    ));
                }
                for grantor in grantors {
                    validate_id("relation grant-option provenance grantor", grantor, false)?;
                    if !grantor.schema.is_empty()
                        || (grantor.name != "public" && !self.roles.contains_key(grantor))
                    {
                        return Err(format!(
                            "relation '{}' grant-option provenance references invalid grantor role '{}'",
                            id, grantor
                        ));
                    }
                }
            }
            for (col_name, stats) in &relation.column_stats {
                if col_name.is_empty() {
                    return Err(format!(
                        "relation '{}' column_stats contains an empty column name",
                        id
                    ));
                }
                if relation.columns_complete
                    && !relation.columns.iter().any(|c| c.name == *col_name)
                {
                    return Err(format!(
                        "relation '{}' column_stats references unknown column '{}'",
                        id, col_name
                    ));
                }
                let is_neg_zero = |v: f32| v == 0.0 && v.is_sign_negative();
                if let Some(nf) = stats.null_frac
                    && (!nf.is_finite() || is_neg_zero(nf) || !(0.0..=1.0).contains(&nf))
                {
                    return Err(format!(
                        "relation '{}' column_stats for '{}' has invalid null_frac {}",
                        id, col_name, nf
                    ));
                }
                if let Some(nd) = stats.n_distinct
                    && (!nd.is_finite() || is_neg_zero(nd) || nd < -1.0)
                {
                    return Err(format!(
                        "relation '{}' column_stats for '{}' has invalid n_distinct {}",
                        id, col_name, nd
                    ));
                }
                if stats.most_common_vals.len() != stats.most_common_freqs.len() {
                    return Err(format!(
                        "relation '{}' column_stats for '{}' has mismatched MCV values ({}) and freqs ({})",
                        id,
                        col_name,
                        stats.most_common_vals.len(),
                        stats.most_common_freqs.len()
                    ));
                }
                let mut mcv_sum = 0.0_f64;
                for &freq in &stats.most_common_freqs {
                    if !freq.is_finite() || is_neg_zero(freq) || !(0.0..=1.0).contains(&freq) {
                        return Err(format!(
                            "relation '{}' column_stats for '{}' has invalid MCV frequency {}",
                            id, col_name, freq
                        ));
                    }
                    mcv_sum += f64::from(freq);
                }
                if mcv_sum > 1.001 {
                    return Err(format!(
                        "relation '{}' column_stats for '{}' has MCV frequencies summing to {:.4} > 1.0",
                        id, col_name, mcv_sum
                    ));
                }
            }
        }
        for (stats_id, routines) in &self.statistics_routines {
            if !extended_statistics_ids.contains(stats_id) {
                return Err(format!(
                    "cache statistics routine dependency references missing statistics object '{}'",
                    stats_id
                ));
            }
            if routines.iter().any(|r| {
                r.schema.trim().is_empty() || r.name.trim().is_empty() || r.inferred_schema
            }) {
                return Err(format!(
                    "cache statistics routine dependency for '{}' has invalid routine identity",
                    stats_id
                ));
            }
        }
        Ok(())
    }

    /// Validates routine cache entries, custom types/domains, and installed extensions.
    fn validate_routines_types_and_extensions(&self) -> Result<(), String> {
        // 2. Validate routine entries and their signature identifiers.
        for (id, function) in &self.functions {
            validate_id("routine cache identity", id, true)?;
            validate_id("routine embedded identity", &function.id, true)?;
            if id != &function.id {
                return Err(format!(
                    "routine cache key '{}' disagrees with embedded identity '{}'",
                    id, function.id
                ));
            }
            if let Some(ref owner) = function.owner
                && (!owner.schema.is_empty() || owner.name.is_empty())
            {
                return Err(format!(
                    "cache routine metadata for '{}' has invalid owner identity",
                    id
                ));
            }
            if function
                .dependent_extensions
                .iter()
                .any(|ext_name| ext_name.trim().is_empty())
            {
                return Err(format!(
                    "cache routine metadata for '{}' has an empty extension name",
                    id
                ));
            }
            if let Some(ref support) = function.support_function
                && (support.schema.trim().is_empty()
                    || support.name.trim().is_empty()
                    || support.inferred_schema)
            {
                return Err(format!(
                    "cache routine metadata for '{}' has invalid support function identity",
                    id
                ));
            }
        }
        // 3. Validate custom types and domains (enum variants, composite fields, range subtypes, domain bases).
        for (id, ty) in &self.types {
            validate_id("type cache identity", id, true)?;
            validate_id("type embedded identity", &ty.id, true)?;
            self.validate_role_ref("type owner identity", &ty.owner)?;
            if id != &ty.id {
                return Err(format!(
                    "type cache key '{}' disagrees with embedded identity '{}'",
                    id, ty.id
                ));
            }
            match &ty.kind {
                TypeKind::Domain {
                    base_type,
                    collation,
                    default_text,
                    not_null_constraint,
                    constraints,
                    ..
                } => {
                    if base_type.trim().is_empty() {
                        return Err(format!("domain '{}' has an empty base type", id));
                    }
                    if collation
                        .as_ref()
                        .is_some_and(|value| value.trim().is_empty())
                    {
                        return Err(format!("domain '{}' has an empty collation", id));
                    }
                    if default_text
                        .as_ref()
                        .is_some_and(|value| value.trim().is_empty())
                    {
                        return Err(format!("domain '{}' has an empty default", id));
                    }
                    if not_null_constraint
                        .as_ref()
                        .is_some_and(|value| value.trim().is_empty())
                    {
                        return Err(format!(
                            "domain '{}' has an empty NOT NULL constraint name",
                            id
                        ));
                    }
                    if constraints.keys().any(|name| name.trim().is_empty()) {
                        return Err(format!("domain '{}' has an empty constraint name", id));
                    }
                }
                TypeKind::Composite { fields } => {
                    let mut names = HashSet::new();
                    for field in fields {
                        if field.name.trim().is_empty() || !names.insert(&field.name) {
                            return Err(format!(
                                "composite type '{}' has an empty or duplicate field name",
                                id
                            ));
                        }
                        if field.data_type.trim().is_empty() {
                            return Err(format!(
                                "composite type '{}' field '{}' has an empty data type",
                                id, field.name
                            ));
                        }
                        if field
                            .collation
                            .as_ref()
                            .is_some_and(|value| value.trim().is_empty())
                        {
                            return Err(format!(
                                "composite type '{}' field '{}' has an empty collation",
                                id, field.name
                            ));
                        }
                    }
                }
                TypeKind::Range {
                    subtype,
                    multirange,
                    collation,
                    opclass,
                    canonical,
                    subtype_diff,
                    ..
                } => {
                    if subtype
                        .as_ref()
                        .is_some_and(|value| value.trim().is_empty())
                    {
                        return Err(format!("range type '{}' has an empty subtype", id));
                    }
                    if multirange
                        .as_ref()
                        .is_some_and(|value| value.inferred_schema)
                    {
                        return Err(format!(
                            "range type '{}' has an inferred multirange identity",
                            id
                        ));
                    }
                    if collation
                        .as_ref()
                        .is_some_and(|value| value.trim().is_empty())
                    {
                        return Err(format!("range type '{}' has an empty collation", id));
                    }
                    for (label, value) in [
                        ("opclass", opclass.as_deref()),
                        ("canonical function", canonical.as_deref()),
                        ("subtype_diff function", subtype_diff.as_deref()),
                    ] {
                        if value.is_some_and(|value| value.trim().is_empty()) {
                            return Err(format!("range type '{}' has an empty {label}", id));
                        }
                    }
                }
                TypeKind::Multirange { range } => {
                    if range.as_ref().is_some_and(|value| value.inferred_schema) {
                        return Err(format!(
                            "multirange type '{}' has an inferred range identity",
                            id
                        ));
                    }
                }
                TypeKind::Enum { variants } => {
                    let mut seen = HashSet::new();
                    if variants.iter().any(|label| !seen.insert(label)) {
                        return Err(format!("enum type '{}' contains duplicate labels", id));
                    }
                }
                TypeKind::Base { options, .. } => {
                    for (label, value) in [
                        ("input function", options.input.as_deref()),
                        ("output function", options.output.as_deref()),
                        ("receive function", options.receive.as_deref()),
                        ("send function", options.send.as_deref()),
                        ("typmod_in function", options.typmod_in.as_deref()),
                        ("typmod_out function", options.typmod_out.as_deref()),
                        ("analyze function", options.analyze.as_deref()),
                        ("subscript function", options.subscript.as_deref()),
                        ("alignment", options.alignment.as_deref()),
                        ("storage", options.storage.as_deref()),
                        ("like type", options.like.as_deref()),
                        ("category", options.category.as_deref()),
                        ("default", options.default.as_deref()),
                        ("element type", options.element.as_deref()),
                        ("delimiter", options.delimiter.as_deref()),
                    ] {
                        if value.is_some_and(|value| value.trim().is_empty()) {
                            return Err(format!("base type '{}' has an empty {label}", id));
                        }
                    }
                }
            }
        }
        // 4. Validate installed extensions, their schemas/owners, and member object references.
        for (name, extension) in &self.extensions {
            if name.is_empty() || extension.name.is_empty() {
                return Err("extension cache contains an empty identity".to_string());
            }
            if name != &extension.name {
                return Err(format!(
                    "extension cache key '{}' disagrees with embedded identity '{}'",
                    name, extension.name
                ));
            }
            if extension
                .schema
                .as_ref()
                .is_some_and(|value| value.is_empty())
            {
                return Err(format!("extension '{}' has an empty schema identity", name));
            }
            if extension
                .version
                .as_ref()
                .is_some_and(|value| value.is_empty())
            {
                return Err(format!("extension '{}' has an empty version", name));
            }
            self.validate_role_ref("extension owner identity", &extension.owner)?;
            for member in &extension.members {
                validate_id("extension member identity", &member.id, false)?;
                if let ExtensionMemberKind::Unmodeled(class) = &member.kind
                    && class.is_empty()
                {
                    return Err(format!(
                        "extension '{}' has a member with an empty catalog class",
                        name
                    ));
                }
            }
            for config in &extension.config_tables {
                validate_id(
                    "extension configuration table identity",
                    &config.table,
                    true,
                )?;
                if config
                    .condition
                    .as_ref()
                    .is_some_and(|value| value.is_empty())
                {
                    return Err(format!(
                        "extension '{}' configuration table has an empty condition",
                        name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates roles, schemas, sequences, sequence ownership, publications, and subscriptions.
    fn validate_roles_schemas_sequences_and_replication(&self) -> Result<(), String> {
        // 5. Validate database roles, schemas, sequences, publications, and subscriptions.
        for (id, role) in &self.roles {
            validate_id("role cache identity", id, false)?;
            validate_id("role embedded identity", &role.id, false)?;
            if id != &role.id {
                return Err(format!(
                    "role cache key '{}' disagrees with embedded identity '{}'",
                    id, role.id
                ));
            }
            if !id.schema.is_empty() {
                return Err(format!(
                    "role '{}' must use the cluster role namespace, not schema '{}'",
                    id.name, id.schema
                ));
            }
        }
        if let Some(role_id) = self.role_membership_cycle() {
            return Err(format!(
                "role membership graph contains a circular path at '{}'",
                role_id.name
            ));
        }
        for (name, schema) in &self.schemas {
            if name.is_empty() {
                return Err("schema cache contains an empty schema identity".to_string());
            }
            if schema.name.is_empty() {
                return Err("schema cache contains an empty embedded schema identity".to_string());
            }
            self.validate_role_ref("schema owner identity", &schema.owner)?;
            if name != &schema.name {
                return Err(format!(
                    "schema cache key '{}' disagrees with embedded identity '{}'",
                    name, schema.name
                ));
            }
        }
        for (id, sequence) in &self.sequences {
            validate_id("sequence cache identity", id, true)?;
            validate_id("sequence embedded identity", &sequence.id, true)?;
            self.validate_role_ref("sequence owner identity", &sequence.owner)?;
            if id != &sequence.id {
                return Err(format!(
                    "sequence cache key '{}' disagrees with embedded identity '{}'",
                    id, sequence.id
                ));
            }
            if self.relations.contains_key(id) {
                return Err(format!(
                    "sequence '{}' collides with another relation-namespace object",
                    id
                ));
            }
            let (type_min, type_max) = match sequence.parameters.data_type.as_str() {
                "smallint" => (i16::MIN as i64, i16::MAX as i64),
                "integer" => (i32::MIN as i64, i32::MAX as i64),
                "bigint" => (i64::MIN, i64::MAX),
                other => {
                    return Err(format!(
                        "sequence '{}' has unsupported data type '{}'",
                        id, other
                    ));
                }
            };
            if sequence.parameters.increment == 0
                || sequence.parameters.cache_size < 1
                || sequence.parameters.min_value < type_min
                || sequence.parameters.max_value > type_max
                || sequence.parameters.min_value >= sequence.parameters.max_value
                || !(sequence.parameters.min_value..=sequence.parameters.max_value)
                    .contains(&sequence.parameters.start_value)
            {
                return Err(format!("sequence '{}' has invalid sequence parameters", id));
            }
        }
        for (name, publication) in &self.publications {
            if name.is_empty() || publication.name.is_empty() {
                return Err("publication cache contains an empty identity".to_string());
            }
            if name != &publication.name {
                return Err(format!(
                    "publication cache key '{}' disagrees with embedded identity '{}'",
                    name, publication.name
                ));
            }
            if let Some(owner) = &publication.owner {
                if owner.is_empty() {
                    return Err(format!(
                        "publication '{}' has an empty owner identity",
                        name
                    ));
                }
                if !self.roles.is_empty() && !self.roles.contains_key(&ObjectId::new("", owner)) {
                    return Err(format!(
                        "publication '{}' owner '{}' is absent from the synchronized role catalog",
                        name, owner
                    ));
                }
            }
            match &publication.scope {
                crate::_internal::analysis::facts::PublicationScope::AllTables { except } => {
                    let mut seen = HashSet::new();
                    for table in except {
                        if table.is_empty() || !seen.insert(table.as_str()) {
                            return Err(format!(
                                "publication '{}' has an empty or duplicate EXCEPT table",
                                name
                            ));
                        }
                    }
                }
                crate::_internal::analysis::facts::PublicationScope::Explicit(objects) => {
                    let mut seen = HashSet::new();
                    for object in objects {
                        let key = match object {
                            crate::_internal::analysis::facts::PublicationObjectFact::Table {
                                name: table,
                                columns,
                                ..
                            } => {
                                let table_name = table.name.resolve();
                                let schema = table
                                    .schema
                                    .as_ref()
                                    .map(|schema| schema.resolve());
                                if table_name.is_empty()
                                    || schema.as_ref().is_some_and(String::is_empty)
                                {
                                    return Err(format!(
                                        "publication '{}' contains an empty table identity",
                                        name
                                    ));
                                }
                                if let Some(columns) = columns {
                                    let mut column_names = HashSet::new();
                                    for column in columns {
                                        if column.is_empty() || !column_names.insert(column.as_str()) {
                                            return Err(format!(
                                                "publication '{}' contains an empty or duplicate table column",
                                                name
                                            ));
                                        }
                                    }
                                }
                                format!(
                                    "table:{}:{table_name}",
                                    schema.unwrap_or_else(|| "unqualified".to_string())
                                )
                            }
                            crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                                schema,
                                ..
                            } => {
                                if schema.is_empty() {
                                    return Err(format!(
                                        "publication '{}' contains an empty schema identity",
                                        name
                                    ));
                                }
                                format!("schema:{schema}")
                            }
                            crate::_internal::analysis::facts::PublicationObjectFact::CurrentSchemaShorthand =>
                                "current_schema".to_string(),
                            crate::_internal::analysis::facts::PublicationObjectFact::Unknown => {
                                return Err(format!(
                                    "publication '{}' contains unsupported unknown scope metadata",
                                    name
                                ));
                            }
                        };
                        if !seen.insert(key) {
                            return Err(format!(
                                "publication '{}' contains duplicate scope metadata",
                                name
                            ));
                        }
                    }
                }
            }
        }
        for (name, subscription) in &self.subscriptions {
            if name.is_empty() || subscription.name.is_empty() {
                return Err("subscription cache contains an empty identity".to_string());
            }
            if name != &subscription.name {
                return Err(format!(
                    "subscription cache key '{}' disagrees with embedded identity '{}'",
                    name, subscription.name
                ));
            }
            if let Some(owner) = &subscription.owner {
                if owner.is_empty() {
                    return Err(format!(
                        "subscription '{}' has an empty owner identity",
                        name
                    ));
                }
                if !self.roles.is_empty() && !self.roles.contains_key(&ObjectId::new("", owner)) {
                    return Err(format!(
                        "subscription '{}' owner '{}' is absent from the synchronized role catalog",
                        name, owner
                    ));
                }
            }
            let mut publication_names = HashSet::new();
            for publication in &subscription.publications {
                if publication.is_empty() || !publication_names.insert(publication) {
                    return Err(format!(
                        "subscription '{}' contains an empty or duplicate publication name",
                        name
                    ));
                }
            }
        }

        for schema in &self.search_path {
            if !self.schemas.is_empty() && !self.schemas.contains_key(schema) {
                return Err(format!(
                    "effective search path references missing schema '{}'",
                    schema
                ));
            }
        }

        for (id, sequence) in &self.sequences {
            if let Some((table_id, column_name)) = &sequence.owned_by {
                validate_id("sequence ownership table identity", table_id, true)?;
                if id.schema != table_id.schema {
                    return Err(format!(
                        "sequence '{}' must be in the same schema as owning table '{}'",
                        id, table_id
                    ));
                }
                if column_name.is_empty() {
                    return Err(format!(
                        "sequence '{}' ownership has an empty column identity",
                        id
                    ));
                }
                let Some(relation) = self.relations.get(table_id) else {
                    let omitted_owner_schema =
                        self.metadata.schemas.as_ref().is_some_and(|schemas| {
                            !schemas.iter().any(|schema| schema == &table_id.schema)
                        });
                    if omitted_owner_schema {
                        continue;
                    }
                    return Err(format!(
                        "sequence '{}' ownership references missing relation '{}'",
                        id, table_id
                    ));
                };
                if !matches!(
                    relation.kind,
                    RelationKind::Table
                        | RelationKind::View
                        | RelationKind::MaterializedView
                        | RelationKind::ForeignTable
                ) {
                    return Err(format!(
                        "sequence '{}' ownership target '{}' is not a table",
                        id, table_id
                    ));
                }
                if !relation.has_column(column_name) {
                    return Err(format!(
                        "sequence '{}' ownership references missing column '{}.{}'",
                        id, table_id, column_name
                    ));
                }
                if matches!(sequence.kind, SequenceKind::Identity)
                    && !relation.identity_columns.contains_key(column_name)
                {
                    return Err(format!(
                        "identity sequence '{}' owns non-identity column '{}.{}'",
                        id, table_id, column_name
                    ));
                }
            }
        }
        let mut identity_sequence_counts: HashMap<(&ObjectId, &str), usize> = HashMap::new();
        for sequence in self.sequences.values() {
            if matches!(sequence.kind, SequenceKind::Identity)
                && let Some((table_id, column_name)) = &sequence.owned_by
            {
                *identity_sequence_counts
                    .entry((table_id, column_name.as_str()))
                    .or_insert(0) += 1;
            }
        }
        let mut partition_parents: HashMap<&ObjectId, Vec<&ObjectId>> = HashMap::new();
        for inheritance in &self.inheritances {
            if inheritance.is_partition {
                partition_parents
                    .entry(&inheritance.child)
                    .or_default()
                    .push(&inheritance.parent);
            }
        }
        for relation in self.relations.values() {
            for column in relation.identity_columns.keys() {
                let owners = identity_sequence_counts
                    .get(&(&relation.id, column.as_str()))
                    .copied()
                    .unwrap_or(0);
                if owners > 1
                    || (owners == 0
                        && !self.identity_is_inherited_from_partition_ancestor(
                            relation,
                            column,
                            &partition_parents,
                            &identity_sequence_counts,
                        ))
                {
                    return Err(format!(
                        "identity column '{}.{}' must have exactly one owned identity sequence",
                        relation.id, column
                    ));
                }
            }
        }

        Ok(())
    }

    /// Validates role membership target sets, SET/ADMIN/INHERIT subsets, and grantor provenance.
    fn validate_role_memberships_and_grantors(&self) -> Result<(), String> {
        // 6. Validate role membership graphs, capability subsets, and grantor provenance.
        for (id, role) in &self.roles {
            let mut memberships = HashSet::new();
            for target in role.member_of.iter().chain(&role.can_set_role_to) {
                validate_id("role membership target", target, false)?;
                if !target.schema.is_empty() {
                    return Err(format!(
                        "role '{}' membership target '{}' must use the cluster role namespace",
                        id.name, target
                    ));
                }
                if !self.roles.contains_key(target) {
                    return Err(format!(
                        "role '{}' membership references missing role '{}'",
                        id, target
                    ));
                }
            }
            for target in &role.member_of {
                if target == id {
                    return Err(format!("role '{}' cannot be a member of itself", id.name));
                }
                if !memberships.insert(target) {
                    return Err(format!(
                        "role '{}' contains duplicate membership in '{}'",
                        id.name, target.name
                    ));
                }
            }
            let mut set_role_targets = HashSet::new();
            for target in &role.can_set_role_to {
                if !memberships.contains(target) {
                    return Err(format!(
                        "role '{}' has SET ROLE access to '{}' without membership",
                        id.name, target.name
                    ));
                }
                if !set_role_targets.insert(target) {
                    return Err(format!(
                        "role '{}' contains duplicate SET ROLE target '{}'",
                        id.name, target.name
                    ));
                }
            }
            let mut admin_targets = HashSet::new();
            for target in &role.can_administer_membership {
                if !memberships.contains(target) {
                    return Err(format!(
                        "role '{}' has ADMIN option for '{}' without membership",
                        id.name, target.name
                    ));
                }
                if !admin_targets.insert(target) {
                    return Err(format!(
                        "role '{}' contains duplicate ADMIN target '{}'",
                        id.name, target.name
                    ));
                }
            }
            let mut inherit_targets = HashSet::new();
            for target in &role.can_inherit_from {
                if !memberships.contains(target) {
                    return Err(format!(
                        "role '{}' has INHERIT option for '{}' without membership",
                        id.name, target.name
                    ));
                }
                if !inherit_targets.insert(target) {
                    return Err(format!(
                        "role '{}' contains duplicate INHERIT target '{}'",
                        id.name, target.name
                    ));
                }
            }
        }
        let mut membership_grantors = HashSet::new();
        let mut membership_edges: HashSet<(&ObjectId, &ObjectId)> = HashSet::new();
        for provenance in &self.role_membership_grantors {
            validate_id("role membership grantee", &provenance.member, false)?;
            validate_id("role membership role", &provenance.role, false)?;
            validate_id("role membership grantor", &provenance.grantor, false)?;
            for id in [&provenance.member, &provenance.role, &provenance.grantor] {
                if !id.schema.is_empty() {
                    return Err(format!(
                        "role membership provenance '{}' must use the cluster role namespace",
                        id
                    ));
                }
                if !self.roles.contains_key(id) {
                    return Err(format!(
                        "role membership provenance references missing role '{}'",
                        id
                    ));
                }
            }
            let Some(member) = self.roles.get(&provenance.member) else {
                unreachable!("validated role provenance member disappeared")
            };
            if !member.member_of.contains(&provenance.role) {
                return Err(format!(
                    "role membership provenance '{}' -> '{}' has no membership edge",
                    provenance.member, provenance.role
                ));
            }
            // PostgreSQL 16+ may record several memberships for the same
            // edge, one per grantor.  Uniqueness applies to the full tuple,
            // not the (member, role) pair.
            if !membership_grantors.insert((
                provenance.member.clone(),
                provenance.role.clone(),
                provenance.grantor.clone(),
            )) {
                return Err(format!(
                    "duplicate role membership provenance for '{}' -> '{}' by '{}'",
                    provenance.member, provenance.role, provenance.grantor
                ));
            }
            membership_edges.insert((&provenance.member, &provenance.role));
        }
        if self.role_membership_grantors_complete {
            for (member_id, role) in &self.roles {
                for role_id in &role.member_of {
                    if !membership_edges.contains(&(member_id, role_id)) {
                        return Err(format!(
                            "complete role membership provenance is missing for '{}' -> '{}'",
                            member_id, role_id
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validates table constraints, constraint key columns, indexes, and cluster/replica-identity indexes.
    fn validate_constraints_and_indexes(&self) -> Result<(), String> {
        let mut constraint_ids = HashSet::new();
        let mut key_or_not_null_constraints: HashSet<(&ObjectId, &str)> = HashSet::new();
        let index_by_table_and_id: HashMap<(&ObjectId, &ObjectId), &IndexCache> = self
            .indexes
            .iter()
            .map(|index| ((&index.table_id, &index.index_id), index))
            .collect();
        // 7. Validate table constraints, key-column sets, and indexes against their owning relations.
        for constraint in &self.constraints {
            validate_id("constraint table identity", &constraint.table_id, true)?;
            if constraint.name.is_empty() {
                return Err(format!(
                    "constraint on '{}' has an empty constraint name",
                    constraint.table_id
                ));
            }
            let Some(relation) = self.relations.get(&constraint.table_id) else {
                return Err(format!(
                    "constraint '{}.{}' references a missing relation",
                    constraint.table_id, constraint.name
                ));
            };
            let allowed_target = matches!(relation.kind, RelationKind::Table)
                || (matches!(relation.kind, RelationKind::ForeignTable)
                    && matches!(
                        constraint.kind,
                        ConstraintKind::Check | ConstraintKind::NotNull
                    ));
            if !allowed_target {
                return Err(format!(
                    "constraint '{}.{}' targets a non-table relation",
                    constraint.table_id, constraint.name
                ));
            }
            if !constraint_ids.insert((constraint.table_id.clone(), constraint.name.clone())) {
                return Err(format!(
                    "constraint '{}.{}' appears more than once",
                    constraint.table_id, constraint.name
                ));
            }
            if matches!(
                constraint.kind,
                ConstraintKind::PrimaryKey | ConstraintKind::Unique | ConstraintKind::NotNull
            ) {
                key_or_not_null_constraints
                    .insert((&constraint.table_id, constraint.name.as_str()));
            }
            if matches!(constraint.kind, ConstraintKind::Check)
                && constraint
                    .definition
                    .as_deref()
                    .is_none_or(|definition| definition.trim().is_empty())
            {
                return Err(format!(
                    "CHECK constraint '{}.{}' lacks its expression definition",
                    constraint.table_id, constraint.name
                ));
            }
            if let Some(backing_index) = &constraint.backing_index {
                if !matches!(
                    constraint.kind,
                    ConstraintKind::PrimaryKey | ConstraintKind::Unique | ConstraintKind::Exclusion
                ) {
                    return Err(format!(
                        "constraint '{}.{}' has a backing index but is not a key or exclusion constraint",
                        constraint.table_id, constraint.name
                    ));
                }
                validate_id("constraint backing index identity", backing_index, true)?;
                let Some(index) = index_by_table_and_id
                    .get(&(&constraint.table_id, backing_index))
                    .copied()
                else {
                    return Err(format!(
                        "constraint '{}.{}' references missing or unrelated backing index '{}'",
                        constraint.table_id, constraint.name, backing_index
                    ));
                };
                if !index.definition.is_usable() {
                    return Err(format!(
                        "constraint '{}.{}' references an unusable backing index '{}'",
                        constraint.table_id, constraint.name, backing_index
                    ));
                }
                if matches!(
                    constraint.kind,
                    ConstraintKind::PrimaryKey | ConstraintKind::Unique
                ) && !index.definition.unique
                {
                    return Err(format!(
                        "constraint '{}.{}' references non-unique backing index '{}'",
                        constraint.table_id, constraint.name, backing_index
                    ));
                }
            }
        }
        let mut constraint_key_ids = HashSet::new();
        for key in &self.constraint_keys {
            validate_id("constraint key table identity", &key.table_id, true)?;
            if key.constraint_name.is_empty() {
                return Err(format!(
                    "constraint key on '{}' has an empty constraint name",
                    key.table_id
                ));
            }
            let Some(relation) = self.relations.get(&key.table_id) else {
                return Err(format!(
                    "constraint key '{}.{}' references a missing relation",
                    key.table_id, key.constraint_name
                ));
            };
            if !matches!(
                relation.kind,
                RelationKind::Table | RelationKind::ForeignTable
            ) {
                return Err(format!(
                    "constraint key '{}.{}' targets a non-table relation",
                    key.table_id, key.constraint_name
                ));
            }
            let valid_target_kind = key_or_not_null_constraints
                .contains(&(&key.table_id, key.constraint_name.as_str()));
            if !valid_target_kind {
                return Err(format!(
                    "constraint key '{}.{}' has no matching primary, unique, or not-null constraint",
                    key.table_id, key.constraint_name
                ));
            }
            if key.columns.is_empty() {
                return Err(format!(
                    "constraint key '{}.{}' has no column identities",
                    key.table_id, key.constraint_name
                ));
            }
            let mut key_columns = HashSet::new();
            if let Some(column) = key
                .columns
                .iter()
                .find(|column| !key_columns.insert(column.as_str()))
            {
                return Err(format!(
                    "constraint key '{}.{}' repeats column '{}'",
                    key.table_id, key.constraint_name, column
                ));
            }
            for column in &key.columns {
                if !relation.has_column(column) {
                    return Err(format!(
                        "constraint key '{}.{}' references missing column '{}.{}'",
                        key.table_id, key.constraint_name, key.table_id, column
                    ));
                }
            }
            if !constraint_key_ids.insert((key.table_id.clone(), key.constraint_name.clone())) {
                return Err(format!(
                    "constraint key '{}.{}' appears more than once",
                    key.table_id, key.constraint_name
                ));
            }
        }
        let mut index_ids = HashSet::new();
        for index in &self.indexes {
            validate_id("index identity", &index.index_id, true)?;
            validate_id("index table identity", &index.table_id, true)?;
            if index.index_id.schema != index.table_id.schema {
                return Err(format!(
                    "index '{}' must be in the same schema as indexed relation '{}'",
                    index.index_id, index.table_id
                ));
            }
            if self.relations.contains_key(&index.index_id)
                || self.sequences.contains_key(&index.index_id)
            {
                return Err(format!(
                    "index '{}' collides with another relation-namespace object",
                    index.index_id
                ));
            }
            if index.definition.method.as_deref().is_none_or(str::is_empty) {
                return Err(format!(
                    "index '{}' has an empty access method",
                    index.index_id
                ));
            }
            let Some(relation) = self.relations.get(&index.table_id) else {
                return Err(format!(
                    "index '{}' references missing relation '{}'",
                    index.index_id, index.table_id
                ));
            };
            if !matches!(
                relation.kind,
                RelationKind::Table | RelationKind::MaterializedView
            ) {
                return Err(format!(
                    "index '{}' targets a non-indexable relation '{}'",
                    index.index_id, index.table_id
                ));
            }
            if !index_ids.insert(index.index_id.clone()) {
                return Err(format!("index '{}' appears more than once", index.index_id));
            }
            // `keys` counts expression keys too, so this cannot be satisfied by an
            // index that merely recorded expression positions as absent columns.
            if index.definition.keys.is_empty() {
                return Err(format!(
                    "index '{}' has no key column identities",
                    index.index_id
                ));
            }
            if !index.dependency_columns_known {
                return Err(format!(
                    "index '{}' is missing complete dependency-column evidence",
                    index.index_id
                ));
            }
            for column in index
                .definition
                .key_column_names()
                .iter()
                .chain(&index.definition.included_column_names())
                .chain(&index.dependency_columns)
            {
                if !relation.has_column(column) {
                    return Err(format!(
                        "index '{}' references missing column '{}.{}'",
                        index.index_id, index.table_id, column
                    ));
                }
            }
        }

        // These relation fields are consumed by typed ALTER TABLE handling.
        // Validate their cross-catalog references at the cache boundary so a
        // decoded baseline cannot turn malformed metadata into an exact state.
        for relation in self.relations.values() {
            if let Some(cluster_index) = &relation.cluster_index {
                let index_id = ObjectId::new(&relation.id.schema, cluster_index);
                if !index_by_table_and_id.contains_key(&(&relation.id, &index_id)) {
                    return Err(format!(
                        "relation '{}' clusters on index '{}' that does not belong to it",
                        relation.id, cluster_index
                    ));
                }
            }
            let Some(replica_identity) = &relation.replica_identity else {
                continue;
            };
            let Some(index_name) = replica_identity.strip_prefix("USING INDEX ") else {
                if matches!(
                    replica_identity.as_str(),
                    "DEFAULT" | "NOTHING" | "FULL" | "USING INDEX"
                ) {
                    continue;
                }
                return Err(format!(
                    "relation '{}' has an invalid replica identity '{}'",
                    relation.id, replica_identity
                ));
            };
            if index_name.is_empty() {
                return Err(format!(
                    "relation '{}' has an empty replica identity index",
                    relation.id
                ));
            }
            let index_id = ObjectId::new(&relation.id.schema, index_name);
            let Some(index) = index_by_table_and_id
                .get(&(&relation.id, &index_id))
                .copied()
            else {
                return Err(format!(
                    "relation '{}' uses missing replica identity index '{}'",
                    relation.id, index_name
                ));
            };
            let all_keys_not_null = index.definition.key_column_names().iter().all(|column| {
                relation
                    .get_column(column)
                    .is_some_and(|column| !column.is_nullable)
            });
            if !index.definition.is_usable()
                || !index.definition.unique
                || index.definition.has_predicate()
                || index.definition.has_expression_keys()
                || !index.is_immediate
                || !all_keys_not_null
            {
                return Err(format!(
                    "relation '{}' uses ineligible replica identity index '{}'",
                    relation.id, index_name
                ));
            }
        }
        Ok(())
    }

    /// Validates triggers, parent trigger links, foreign keys, and table inheritance/partition edges.
    fn validate_triggers_fks_and_inheritance(&self) -> Result<(), String> {
        // 8. Validate triggers, foreign keys, inheritance/partition edges, and column/view/routine dependencies.
        let mut trigger_ids = HashSet::new();
        for trigger in &self.triggers {
            validate_id("trigger identity", &trigger.trigger_id, true)?;
            validate_id("trigger table identity", &trigger.table_id, true)?;
            validate_id("trigger function identity", &trigger.function_id, true)?;
            if trigger.trigger_id.schema != trigger.table_id.schema {
                return Err(format!(
                    "trigger '{}' must be in the same schema as trigger table '{}'",
                    trigger.trigger_id, trigger.table_id
                ));
            }
            let Some(relation) = self.relations.get(&trigger.table_id) else {
                return Err(format!(
                    "trigger '{}' references missing relation '{}'",
                    trigger.trigger_id, trigger.table_id
                ));
            };
            if !matches!(
                relation.kind,
                RelationKind::Table | RelationKind::View | RelationKind::ForeignTable
            ) {
                return Err(format!(
                    "trigger '{}' targets a relation kind that cannot have triggers",
                    trigger.trigger_id
                ));
            }
            if !trigger_ids.insert((trigger.table_id.clone(), trigger.trigger_id.name.clone())) {
                return Err(format!(
                    "trigger '{}' appears more than once on relation '{}'",
                    trigger.trigger_id.name, trigger.table_id
                ));
            }
        }
        let trigger_keys: HashSet<ObjectId> = self
            .triggers
            .iter()
            .map(|trigger| {
                ObjectId::new(
                    &trigger.table_id.schema,
                    format!("{}\0{}", trigger.table_id.name, trigger.trigger_id.name),
                )
            })
            .collect();
        for trigger in &self.triggers {
            if let Some(parent_id) = &trigger.parent_trigger_id {
                if !trigger.row_level {
                    return Err(format!(
                        "statement-level trigger '{}' cannot be a partition clone",
                        trigger.trigger_id
                    ));
                }
                if !trigger_keys.contains(parent_id) {
                    let omitted_schema = self.metadata.schemas.as_ref().is_some_and(|schemas| {
                        !schemas.iter().any(|schema| schema == &parent_id.schema)
                    });
                    if !omitted_schema {
                        return Err(format!(
                            "trigger '{}' references missing parent trigger '{}'",
                            trigger.trigger_id, parent_id
                        ));
                    }
                }
            }
        }
        let fk_constraints: HashSet<(&ObjectId, &str)> = self
            .constraints
            .iter()
            .filter(|constraint| {
                matches!(
                    constraint.kind,
                    crate::_internal::model::constraint::ConstraintKind::ForeignKey
                )
            })
            .map(|constraint| (&constraint.table_id, constraint.name.as_str()))
            .collect();
        let mut foreign_key_ids = HashSet::new();
        for foreign_key in &self.foreign_keys {
            validate_id("foreign-key source identity", &foreign_key.from_table, true)?;
            validate_id("foreign-key target identity", &foreign_key.to_table, true)?;
            if foreign_key.constraint_name.is_empty() {
                return Err(format!(
                    "foreign key on '{}' has an empty constraint name",
                    foreign_key.from_table
                ));
            }
            let Some(from_relation) = self.relations.get(&foreign_key.from_table) else {
                return Err(format!(
                    "foreign key '{}.{}' references a missing relation",
                    foreign_key.from_table, foreign_key.constraint_name
                ));
            };
            let Some(to_relation) = self.relations.get(&foreign_key.to_table) else {
                return Err(format!(
                    "foreign key '{}.{}' references a missing relation",
                    foreign_key.from_table, foreign_key.constraint_name
                ));
            };
            if !matches!(from_relation.kind, RelationKind::Table)
                || !matches!(to_relation.kind, RelationKind::Table)
            {
                return Err(format!(
                    "foreign key '{}.{}' must reference tables",
                    foreign_key.from_table, foreign_key.constraint_name
                ));
            }
            if foreign_key.from_columns.is_empty() || foreign_key.to_columns.is_empty() {
                return Err(format!(
                    "foreign key '{}.{}' is missing ordered column identities",
                    foreign_key.from_table, foreign_key.constraint_name
                ));
            }
            if foreign_key.from_columns.len() != foreign_key.to_columns.len() {
                return Err(format!(
                    "foreign key '{}.{}' has {} source columns but {} referenced columns",
                    foreign_key.from_table,
                    foreign_key.constraint_name,
                    foreign_key.from_columns.len(),
                    foreign_key.to_columns.len()
                ));
            }
            let column_count = foreign_key.from_columns.len();
            for (label, operators) in [
                ("PK/FK", &foreign_key.pk_fk_equality_operators),
                ("PK/PK", &foreign_key.pk_pk_equality_operators),
                ("FK/FK", &foreign_key.fk_fk_equality_operators),
            ] {
                if operators.len() != column_count
                    || operators.iter().any(|operator| operator.trim().is_empty())
                {
                    return Err(format!(
                        "foreign key '{}.{}' has incomplete {} equality-operator evidence",
                        foreign_key.from_table, foreign_key.constraint_name, label
                    ));
                }
            }
            let mut source_columns = HashSet::new();
            if let Some(column) = foreign_key
                .from_columns
                .iter()
                .find(|column| !source_columns.insert(column.as_str()))
            {
                return Err(format!(
                    "foreign key '{}.{}' repeats source column '{}'",
                    foreign_key.from_table, foreign_key.constraint_name, column
                ));
            }
            let mut target_columns = HashSet::new();
            if let Some(column) = foreign_key
                .to_columns
                .iter()
                .find(|column| !target_columns.insert(column.as_str()))
            {
                return Err(format!(
                    "foreign key '{}.{}' repeats referenced column '{}'",
                    foreign_key.from_table, foreign_key.constraint_name, column
                ));
            }
            for column in &foreign_key.from_columns {
                if !from_relation.has_column(column) {
                    return Err(format!(
                        "foreign key '{}.{}' references missing source column '{}.{}'",
                        foreign_key.from_table,
                        foreign_key.constraint_name,
                        foreign_key.from_table,
                        column
                    ));
                }
            }
            for column in &foreign_key.to_columns {
                if !to_relation.has_column(column) {
                    return Err(format!(
                        "foreign key '{}.{}' references missing target column '{}.{}'",
                        foreign_key.from_table,
                        foreign_key.constraint_name,
                        foreign_key.to_table,
                        column
                    ));
                }
            }
            if !foreign_key_ids.insert((
                foreign_key.from_table.clone(),
                foreign_key.constraint_name.clone(),
            )) {
                return Err(format!(
                    "foreign key '{}.{}' appears more than once",
                    foreign_key.from_table, foreign_key.constraint_name
                ));
            }
            if !fk_constraints.contains(&(
                &foreign_key.from_table,
                foreign_key.constraint_name.as_str(),
            )) {
                return Err(format!(
                    "foreign key '{}.{}' has no matching constraint",
                    foreign_key.from_table, foreign_key.constraint_name
                ));
            }
        }
        let mut inheritance_pairs = HashSet::new();
        let mut pending_parents = HashSet::new();
        for inheritance in &self.inheritances {
            validate_id("inheritance child identity", &inheritance.child, true)?;
            validate_id("inheritance parent identity", &inheritance.parent, true)?;
            if inheritance.child == inheritance.parent || inheritance.sequence < 1 {
                return Err(format!(
                    "inheritance '{} -> {}' has invalid direct relationship metadata",
                    inheritance.child, inheritance.parent
                ));
            }
            if inheritance.detach_pending {
                if !inheritance.is_partition
                    || self
                        .relations
                        .get(&inheritance.parent)
                        .is_some_and(|parent| parent.partition_type.is_none())
                    || self
                        .relations
                        .get(&inheritance.child)
                        .is_some_and(|child| child.partition_bound.is_none())
                {
                    return Err(
                        "pending detach requires a bounded partition and partitioned parent".into(),
                    );
                }
                if !pending_parents.insert(inheritance.parent.clone()) {
                    return Err("a partitioned parent cannot have multiple pending detaches".into());
                }
            }
            let omitted_schema = |schema: &str| {
                self.metadata
                    .schemas
                    .as_ref()
                    .is_some_and(|schemas| !schemas.iter().any(|known| known == schema))
            };
            for id in [&inheritance.child, &inheritance.parent] {
                if let Some(relation) = self.relations.get(id) {
                    if !relation.kind.is_table_like() {
                        return Err(format!(
                            "inheritance '{} -> {}' must reference tables",
                            inheritance.child, inheritance.parent
                        ));
                    }
                } else if !omitted_schema(&id.schema) {
                    return Err(format!(
                        "inheritance '{} -> {}' references a missing relation '{}'",
                        inheritance.child, inheritance.parent, id
                    ));
                }
            }
            if !inheritance_pairs.insert((
                inheritance.child.clone(),
                inheritance.parent.clone(),
                inheritance.sequence,
            )) {
                return Err(format!(
                    "inheritance '{} -> {}' appears more than once at sequence {}",
                    inheritance.child, inheritance.parent, inheritance.sequence
                ));
            }
        }
        Ok(())
    }

    /// Validates constraint/generated-column/default-sequence/view/routine dependency graphs and custom casts.
    fn validate_catalog_dependency_graphs(&self) -> Result<(), String> {
        let check_or_exclusion_constraints: HashSet<(&ObjectId, &str)> = self
            .constraints
            .iter()
            .filter(|constraint| {
                matches!(
                    constraint.kind,
                    crate::_internal::model::constraint::ConstraintKind::Check
                        | crate::_internal::model::constraint::ConstraintKind::Exclusion
                )
            })
            .map(|constraint| (&constraint.table_id, constraint.name.as_str()))
            .collect();
        let mut constraint_dependency_ids = HashSet::new();
        for dependency in &self.constraint_dependencies {
            validate_id(
                "constraint dependency table identity",
                &dependency.table_id,
                true,
            )?;
            if dependency.constraint_name.is_empty() {
                return Err(format!(
                    "constraint dependency on '{}' has an empty constraint name",
                    dependency.table_id
                ));
            }
            if !constraint_dependency_ids.insert((
                dependency.table_id.clone(),
                dependency.constraint_name.clone(),
            )) {
                return Err(format!(
                    "constraint dependency '{}.{}' appears more than once",
                    dependency.table_id, dependency.constraint_name
                ));
            }
            let Some(relation) = self.relations.get(&dependency.table_id) else {
                return Err(format!(
                    "constraint dependency '{}' references missing relation '{}'",
                    dependency.constraint_name, dependency.table_id
                ));
            };
            if !check_or_exclusion_constraints
                .contains(&(&dependency.table_id, dependency.constraint_name.as_str()))
            {
                return Err(format!(
                    "constraint dependency '{}.{}' has no matching CHECK or EXCLUDE constraint",
                    dependency.table_id, dependency.constraint_name
                ));
            }
            for column in &dependency.columns {
                if !relation.has_column(column) {
                    return Err(format!(
                        "constraint dependency '{}.{}' references missing column '{}.{}'",
                        dependency.table_id,
                        dependency.constraint_name,
                        dependency.table_id,
                        column
                    ));
                }
            }
        }
        let mut generated_dependency_ids = HashSet::new();
        for dependency in &self.generated_column_dependencies {
            validate_id(
                "generated dependency table identity",
                &dependency.table_id,
                true,
            )?;
            if dependency.column_name.is_empty() || dependency.depends_on_column.is_empty() {
                return Err(format!(
                    "generated dependency on '{}' has an empty column identity",
                    dependency.table_id
                ));
            }
            if !generated_dependency_ids.insert((
                dependency.table_id.clone(),
                dependency.column_name.clone(),
                dependency.depends_on_column.clone(),
            )) {
                return Err(format!(
                    "generated column dependency '{}.{} -> {}' appears more than once",
                    dependency.table_id, dependency.column_name, dependency.depends_on_column
                ));
            }
            if dependency.column_name == dependency.depends_on_column {
                return Err(format!(
                    "generated column dependency '{}.{}' cannot depend on itself",
                    dependency.table_id, dependency.column_name
                ));
            }
            let Some(relation) = self.relations.get(&dependency.table_id) else {
                return Err(format!(
                    "generated column dependency references missing relation '{}'",
                    dependency.table_id
                ));
            };
            if !relation.has_column(&dependency.column_name) {
                return Err(format!(
                    "generated column dependency references missing generated column '{}.{}'",
                    dependency.table_id, dependency.column_name
                ));
            }
            if !relation.has_column(&dependency.depends_on_column) {
                return Err(format!(
                    "generated column dependency '{}.{}' references missing source column '{}.{}'",
                    dependency.table_id,
                    dependency.column_name,
                    dependency.table_id,
                    dependency.depends_on_column
                ));
            }
        }
        let mut default_sequence_dependency_ids = HashSet::new();
        for dependency in &self.default_sequence_dependencies {
            validate_id(
                "default dependency table identity",
                &dependency.table_id,
                true,
            )?;
            validate_id(
                "default dependency sequence identity",
                &dependency.sequence_id,
                true,
            )?;
            if dependency.column_name.is_empty() {
                return Err(format!(
                    "default sequence dependency on '{}' has an empty column identity",
                    dependency.table_id
                ));
            }
            if !default_sequence_dependency_ids.insert((
                dependency.table_id.clone(),
                dependency.column_name.clone(),
                dependency.sequence_id.clone(),
            )) {
                return Err(format!(
                    "default sequence dependency '{}.{} -> {}' appears more than once",
                    dependency.table_id, dependency.column_name, dependency.sequence_id
                ));
            }
            let Some(relation) = self.relations.get(&dependency.table_id) else {
                return Err(format!(
                    "default sequence dependency references missing relation '{}'",
                    dependency.table_id
                ));
            };
            if !relation.has_column(&dependency.column_name) {
                return Err(format!(
                    "default sequence dependency '{}.{}' references missing column",
                    dependency.table_id, dependency.column_name
                ));
            }
            if !self.sequences.contains_key(&dependency.sequence_id)
                && !self.metadata.schemas.as_ref().is_some_and(|schemas| {
                    !schemas.iter().any(|s| s == &dependency.sequence_id.schema)
                })
            {
                return Err(format!(
                    "default sequence dependency references missing sequence '{}'",
                    dependency.sequence_id
                ));
            }
        }
        let mut view_dependency_ids = HashSet::new();
        for dependency in &self.dependencies {
            validate_id("view dependent identity", &dependency.dependent, true)?;
            validate_id("view referenced identity", &dependency.referenced, true)?;
            if !view_dependency_ids.insert((
                dependency.dependent.clone(),
                dependency.referenced.clone(),
                dependency.referenced_column.clone(),
            )) {
                return Err(format!(
                    "view dependency '{} -> {}' appears more than once",
                    dependency.dependent, dependency.referenced
                ));
            }
            let omitted_schema = |schema: Option<&str>| {
                self.metadata
                    .schemas
                    .as_ref()
                    .zip(schema)
                    .is_some_and(|(schemas, schema)| !schemas.iter().any(|known| known == schema))
            };
            let object_missing = !self.relations.contains_key(&dependency.dependent);
            let referenced_missing = !self.relations.contains_key(&dependency.referenced);
            if (object_missing && !omitted_schema(Some(&dependency.dependent.schema)))
                || (referenced_missing && !omitted_schema(Some(&dependency.referenced.schema)))
            {
                return Err(format!(
                    "view dependency '{} -> {}' references a missing relation",
                    dependency.dependent, dependency.referenced
                ));
            }
            if let Some(relation) = self.relations.get(&dependency.dependent)
                && !matches!(
                    relation.kind,
                    RelationKind::View | RelationKind::MaterializedView
                )
            {
                return Err(format!(
                    "view dependency '{} -> {}' has a non-view dependent",
                    dependency.dependent, dependency.referenced
                ));
            }
            if let Some(column) = &dependency.referenced_column
                && column.is_empty()
            {
                return Err(format!(
                    "view dependency '{} -> {}' has an empty referenced column identity",
                    dependency.dependent, dependency.referenced
                ));
            }
            if let Some(column) = &dependency.referenced_column
                && let Some(relation) = self.relations.get(&dependency.referenced)
                && !relation.has_column(column)
                && !matches!(
                    column.as_str(),
                    "tableoid" | "ctid" | "xmin" | "xmax" | "cmin" | "cmax"
                )
            {
                return Err(format!(
                    "view dependency '{} -> {}' references missing column '{}.{}'",
                    dependency.dependent, dependency.referenced, dependency.referenced, column
                ));
            }
        }
        let mut seen_routine_deps = HashSet::new();
        for dep in &self.routine_dependencies {
            validate_id(
                "routine dependency dependent identity",
                &dep.dependent,
                true,
            )?;
            if !seen_routine_deps.insert(dep.clone()) {
                return Err(format!(
                    "routine dependency for '{}' appears more than once",
                    dep.dependent
                ));
            }
            let omitted_schema = |schema: &str| {
                self.metadata
                    .schemas
                    .as_ref()
                    .is_some_and(|schemas| !schemas.iter().any(|known| known == schema))
            };
            if !self.functions.contains_key(&dep.dependent)
                && !omitted_schema(&dep.dependent.schema)
            {
                return Err(format!(
                    "routine dependency for '{}' references a missing routine",
                    dep.dependent
                ));
            }
            match &dep.target {
                RoutineDependencyTarget::Relation { relation, column } => {
                    validate_id("routine dependency relation identity", relation, true)?;
                    if !self.relations.contains_key(relation)
                        && !self.sequences.contains_key(relation)
                        && !omitted_schema(&relation.schema)
                    {
                        return Err(format!(
                            "routine dependency '{} -> {}' references a missing relation",
                            dep.dependent, relation
                        ));
                    }
                    if let Some(col) = column {
                        if col.is_empty() {
                            return Err(format!(
                                "routine dependency '{} -> {}' has an empty column identity",
                                dep.dependent, relation
                            ));
                        }
                        if let Some(rel) = self.relations.get(relation)
                            && !rel.has_column(col)
                            && !matches!(
                                col.as_str(),
                                "tableoid" | "ctid" | "xmin" | "xmax" | "cmin" | "cmax"
                            )
                        {
                            return Err(format!(
                                "routine dependency '{} -> {}' references missing column '{}.{}'",
                                dep.dependent, relation, relation, col
                            ));
                        }
                    }
                }
                RoutineDependencyTarget::Routine { routine } => {
                    validate_id("routine dependency target routine identity", routine, true)?;
                }
                RoutineDependencyTarget::Type { ty } => {
                    validate_id("routine dependency target type identity", ty, true)?;
                }
            }
        }

        if let Some(casts) = &self.casts {
            casts.validate_invariants()?;
        }

        Ok(())
    }

    /// Return this cache only when all semantic invariants pass validation.
    /// This is the supported constructor for library callers that build a
    /// cache without going through the on-disk decoder.
    #[cfg(test)]
    pub(crate) fn validated(self) -> Result<Self, String> {
        self.validate_semantics()?;
        Ok(self)
    }
}

/// Cache identities are authoritative catalog names, never resolver guesses.
/// Reject malformed or inferred IDs at the boundary so every downstream map
/// lookup has one canonical representation.
fn validate_id(label: &str, id: &ObjectId, require_schema: bool) -> Result<(), String> {
    if id.name.is_empty() {
        return Err(format!("{label} has an empty object name"));
    }
    if require_schema && id.schema.is_empty() {
        return Err(format!(
            "{label} '{}' must include a schema identity",
            id.name
        ));
    }
    if id.inferred_schema {
        return Err(format!(
            "{label} '{}' is marked as an inferred schema identity",
            id
        ));
    }
    Ok(())
}
