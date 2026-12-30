//! Top-level catalog extraction coordinator (`populate_cache`) that runs all `load_*` queries
//! inside a single read-only repeatable-read snapshot and assembles a validated [`DbCache`].

use super::*;

pub(super) fn populate_validated_cache(
    client: &mut Client,
    schemas: Option<&[String]>,
) -> Result<crate::_internal::db::cache::ValidatedDbCache> {
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .context("Failed to start read-only cache synchronization transaction")?;
    let cache = populate_validated_cache_from_client(&mut transaction, schemas)?;
    transaction
        .commit()
        .context("Failed to commit cache synchronization transaction")?;
    Ok(cache)
}

#[cfg(test)]
pub(crate) fn populate_cache(client: &mut Client, schemas: Option<&[String]>) -> Result<DbCache> {
    populate_validated_cache(client, schemas)
        .map(crate::_internal::db::cache::ValidatedDbCache::into_inner)
}

#[doc(hidden)]
#[cfg(test)]
pub(crate) fn populate_cache_in_current_transaction(
    client: &mut Client,
    schemas: Option<&[String]>,
) -> Result<DbCache> {
    populate_cache_from_client(client, schemas)
}

/// A view's dependencies on the routines and types its body uses.
///
/// `pg_depend` records these from the view's rewrite rules, so a view loaded
/// from the catalog carries the same obligations as one built from statements.
/// The routine signature is formed exactly as `load_routines` forms it, so a
/// drop matches whichever path produced the view.
#[cfg(test)]
pub(super) fn populate_cache_from_client(
    client: &mut impl GenericClient,
    schemas: Option<&[String]>,
) -> Result<DbCache> {
    populate_validated_cache_from_client(client, schemas)
        .map(crate::_internal::db::cache::ValidatedDbCache::into_inner)
}

fn populate_validated_cache_from_client(
    client: &mut impl GenericClient,
    schemas: Option<&[String]>,
) -> Result<crate::_internal::db::cache::ValidatedDbCache> {
    let normalized_schemas = normalize_schema_scope(schemas)?;
    let schemas = normalized_schemas.as_deref();
    let mut cache = DbCache::new();
    let schema_values = normalized_schemas.clone();
    let provenance = load_provenance(client, schemas)?;
    // Apply bounded transaction-local timeouts after reading server/role
    // provenance so sync queries cannot hang behind locks or slow catalog scans.
    client
        .batch_execute("SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '30s';")
        .context("Failed to apply sync session timeouts")?;
    cache.pg_version_num = Some(provenance.pg_version_num);
    cache.metadata = provenance.metadata;
    cache.database_default_tablespace = provenance.database_default_tablespace;
    cache.server_timezone_is_utc = provenance.server_timezone_is_utc;
    if provenance.server_timezone_is_utc.is_some() {
        cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_SERVER_TIMEZONE;
    }
    let mut coverage = CatalogCoverageBuilder::from_sync_scope(schemas);
    cache.search_path = provenance.search_path;

    let schema_filter = "AND ($1::text[] IS NULL OR n.nspname = ANY($1))";
    let schema_filter_with_fk = r#"
        AND (
            $1::text[] IS NULL
            OR n.nspname = ANY($1)
            OR c.oid IN (
                SELECT conrelid FROM pg_constraint cst
                JOIN pg_class c2 ON c2.oid = cst.confrelid
                JOIN pg_namespace n2 ON n2.oid = c2.relnamespace
                WHERE n2.nspname = ANY($1)
            )
            OR c.oid IN (
                SELECT confrelid FROM pg_constraint cst
                JOIN pg_class c2 ON c2.oid = cst.conrelid
                JOIN pg_namespace n2 ON n2.oid = c2.relnamespace
                WHERE n2.nspname = ANY($1)
            )
        )
    "#;
    let schema_filter_n1_or_n2 =
        "AND ($1::text[] IS NULL OR n1.nspname = ANY($1) OR n2.nspname = ANY($1))";
    let schema_filter_nt = r#"
        AND (
            $1::text[] IS NULL
            OR n_t.nspname = ANY($1)
            OR t.oid IN (
                SELECT conrelid FROM pg_constraint cst
                JOIN pg_class c2 ON c2.oid = cst.confrelid
                JOIN pg_namespace n2 ON n2.oid = c2.relnamespace
                WHERE n2.nspname = ANY($1)
            )
            OR t.oid IN (
                SELECT confrelid FROM pg_constraint cst
                JOIN pg_class c2 ON c2.oid = cst.conrelid
                JOIN pg_namespace n2 ON n2.oid = c2.relnamespace
                WHERE n2.nspname = ANY($1)
            )
        )
    "#;

    // Schemas are an authoritative catalog only for the requested sync scope.
    // FK-only external schemas pulled in below deliberately do not enter it.
    cache.schemas = load_schemas(client, &schema_values, schema_filter)?;

    // Built-ins are cluster-wide, so they are read once and never scoped, and
    // they are read first because every loader that renders a type name needs
    // them to agree with what a migration would resolve.
    cache.builtin_types = Some(load_builtin_types(client)?);
    let builtin_types = cache.builtin_types.as_ref().expect("just loaded");
    cache.opclasses = Some(load_opclasses(client)?);
    cache.collations = Some(load_collations(client)?);
    cache.casts = Some(load_casts(client, builtin_types)?);
    cache.aggregates = Some(load_aggregates(client)?);
    coverage.record(CatalogFamily::Schemas);
    // A scoped request can name schemas that do not exist yet. PostgreSQL's
    // effective search path skips those entries, so do not let them become
    // inferred-present namespaces when the cache is hydrated.
    cache
        .search_path
        .retain(|schema| cache.schemas.contains_key(schema));

    cache.sequences = load_sequences(
        client,
        &schema_values,
        cache.pg_version_num.unwrap_or_default(),
    )?;
    coverage.record(CatalogFamily::Sequences);

    cache.relations =
        load_relations_and_columns(client, schemas, &schema_values, schema_filter_with_fk)?;
    // `pg_stats` silently filters out rows when the sync role lacks SELECT
    // privilege or is blocked by RLS. Only advertise column-stats coverage when
    // stats were actually observable or no populated tables exist.
    let has_populated_table = cache.relations.values().any(|relation| {
        relation.kind.is_table_like()
            && relation.estimated_rows.is_some_and(|rows| rows > 0)
            && !relation.columns.is_empty()
    });
    let has_any_column_stats = cache
        .relations
        .values()
        .any(|relation| !relation.column_stats.is_empty());
    if !has_populated_table || has_any_column_stats {
        cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_COLUMN_STATS;
    }
    coverage.record(CatalogFamily::Relations);

    let (relation_decorations, relation_grants) =
        load_relation_decorations(client, &schema_values, schema_filter_with_fk)?;
    for decoration in relation_decorations {
        let relation = cache
            .relations
            .get_mut(&decoration.relation_id)
            .with_context(|| {
                format!(
                    "relation decoration references omitted relation '{}'",
                    decoration.relation_id
                )
            })?;
        relation.triggers.extend(decoration.triggers);
        relation.policies.extend(decoration.policies);
        relation.policy_commands.extend(decoration.policy_commands);
        relation
            .policy_permissive
            .extend(decoration.policy_permissive);
        relation.policy_columns.extend(decoration.policy_columns);
        relation.rules.extend(decoration.rules);
    }
    for grant in relation_grants {
        let relation = cache
            .relations
            .get_mut(&grant.relation_id)
            .with_context(|| {
                format!(
                    "relation privilege references omitted relation '{}'",
                    grant.relation_id
                )
            })?;
        let privileges = [grant.privilege].into_iter().collect();
        if grant.is_grantable {
            relation
                .privileges
                .grant_from(grant.grantee, privileges, Some(grant.grantor), true);
        } else {
            relation
                .privileges
                .grant_from(grant.grantee, privileges, Some(grant.grantor), false);
        }
    }

    let (triggers, trigger_timing_events) =
        load_triggers(client, &schema_values, schema_filter_with_fk)?;
    cache.triggers = triggers;
    cache.trigger_timing_events = trigger_timing_events;
    coverage.record(CatalogFamily::Triggers);

    cache.constraints = load_constraints(
        client,
        &schema_values,
        schema_filter_with_fk,
        cache.pg_version_num.unwrap_or_default(),
    )?;
    cache.constraint_keys = load_constraint_keys(client, &schema_values, schema_filter_with_fk)?;
    cache.constraint_dependencies =
        load_constraint_dependencies(client, &schema_values, schema_filter_with_fk)?;
    cache.generated_column_dependencies =
        load_generated_column_dependencies(client, &schema_values, schema_filter_with_fk)?;
    coverage.record(CatalogFamily::Constraints);
    cache.default_sequence_dependencies =
        load_default_sequence_dependencies(client, &schema_values, schema_filter_with_fk)?;

    let (foreign_keys, cascade_fks, update_cascade_fks) =
        load_foreign_keys(client, schemas, &schema_values, schema_filter_n1_or_n2)?;
    for (table_id, cname) in cascade_fks {
        if let Some(rel) = cache.relations.get_mut(&table_id) {
            rel.on_delete_cascade_fks.insert(cname);
        }
    }
    for (table_id, cname) in update_cascade_fks {
        if let Some(rel) = cache.relations.get_mut(&table_id) {
            rel.on_update_cascade_fks.insert(cname);
        }
    }
    cache.foreign_keys = foreign_keys;

    cache.inheritances = load_inheritances(client, &schema_values)?;
    cache.index_attachments = load_index_attachments(client, &schema_values)?;
    coverage.record(CatalogFamily::Inheritance);

    cache.indexes = load_indexes(
        client,
        &schema_values,
        schema_filter_nt,
        cache.pg_version_num.unwrap_or_default(),
    )?;
    coverage.record(CatalogFamily::Indexes);

    cache.functions = load_routines(client, &schema_values, schema_filter, builtin_types)?;
    coverage.record(CatalogFamily::Routines);

    let pg_ver = cache.pg_version_num.unwrap_or_default();
    cache.publications = load_publications(client, pg_ver)?;
    cache.publication_rel_columns = load_publication_rel_columns(client, pg_ver)?;
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_PUB_REL_COLUMNS;
    let mut subscriptions_loaded = false;
    if let Some(subs) = load_subscriptions(client, pg_ver)? {
        cache.subscriptions = subs;
        subscriptions_loaded = true;
    }
    if let Some(slots) = load_logical_replication_slots(client)? {
        cache.logical_replication_slots = slots;
        cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_LOGICAL_SLOTS;
    }
    if subscriptions_loaded && let Some(mut sub_rels) = load_subscription_relations(client)? {
        sub_rels.retain(|sub_name, _| cache.subscriptions.contains_key(sub_name));
        cache.subscription_relations = sub_rels;
        cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_SUB_RELS;
    }
    coverage.record(CatalogFamily::Publications);
    if subscriptions_loaded {
        coverage.record(CatalogFamily::Subscriptions);
    }

    cache.types = load_types(client, &schema_values, schema_filter, builtin_types)?;
    coverage.record(CatalogFamily::Types);

    cache.extensions = load_extensions(client, &schema_values, builtin_types)?;
    coverage.record(CatalogFamily::Extensions);

    // Only view dependencies are consumed by cache hydration. Generic
    // pg_depend rows use PostgreSQL dependency codes (n/a/i) and were ignored
    // after synchronization, so avoid loading them into Cache V8.
    cache.dependencies = load_view_dependencies(client, &schema_values)?;
    let builtin_types = cache
        .builtin_types
        .clone()
        .unwrap_or_else(BuiltinTypeCatalogue::fallback);
    cache.view_object_dependencies =
        load_view_object_dependencies(client, &schema_values, &builtin_types)?;
    cache.routine_dependencies = load_routine_dependencies(client, &schema_values, &builtin_types)?;
    cache.routine_dependencies_complete = true;
    cache.statistics_routines =
        load_statistics_routine_dependencies(client, &schema_values, &builtin_types)?;
    cache.statistics_routines.retain(|stats_id, _| {
        cache
            .relations
            .values()
            .any(|rel| rel.extended_statistics.contains_key(stats_id))
    });
    coverage.record(CatalogFamily::Dependencies);
    let scoped_external =
        load_scoped_external_dependencies(client, &schema_values, &builtin_types)?;
    cache.scoped_external_dependencies = scoped_external.edges;
    cache.external_referencing_schemas = scoped_external.external_schemas;
    // All scope-boundary queries above completed inside the same repeatable
    // read transaction. Mark this only after every query succeeds; a cache
    // that was assembled programmatically or by a partial loader remains
    // conservative even if it has a timestamp.
    cache.metadata.boundary_queries_complete = true;

    // Role identity and membership are required to distinguish a valid
    // `SET ROLE` from a migration that PostgreSQL would reject. pg_roles does
    // not expose password hashes or other credentials.
    cache.roles = load_roles(client, cache.pg_version_num.unwrap_or_default())?;
    cache.role_membership_grantors =
        load_role_membership_grantors(client, cache.pg_version_num.unwrap_or_default())?;
    cache.role_membership_grantors_complete = true;
    coverage.record(CatalogFamily::Roles);

    // Cache V14 cluster and non-table privilege catalogs.
    cache.access_methods = Some(load_cluster_objects::load_access_methods(client)?);
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_ACCESS_METHODS;
    cache.tablespaces = Some(load_cluster_objects::load_tablespaces(client)?);
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_TABLESPACES;
    cache.event_triggers = Some(load_cluster_objects::load_event_triggers(client)?);
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_EVENT_TRIGGERS;
    cache.default_acls = Some(load_cluster_objects::load_default_acls(
        client,
        &schema_values,
    )?);
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_DEFAULT_ACLS;
    let non_table_privs =
        load_cluster_objects::load_non_table_privileges(client, &schema_values, &builtin_types)?;
    cache.schema_privileges = non_table_privs.schemas;
    cache.function_privileges = non_table_privs.functions;
    cache.type_privileges = non_table_privs.types;
    cache.sequence_privileges = non_table_privs.sequences;
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_NON_TABLE_PRIVILEGES;
    cache.foreign_data_wrappers = Some(load_cluster_objects::load_foreign_data_wrappers(
        client,
        cache.pg_version_num.unwrap_or(0),
    )?);
    cache.foreign_servers = Some(load_cluster_objects::load_foreign_servers(client)?);
    cache.user_mappings = load_cluster_objects::load_user_mappings(client)?;
    let foreign_table_servers =
        load_cluster_objects::load_foreign_table_servers(client, &schema_values)?;
    for (rel_id, server_name) in foreign_table_servers {
        if let Some(rel) = cache.relations.get_mut(&rel_id) {
            rel.foreign_server = Some(server_name);
        }
    }
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_FDW;
    cache.languages = Some(load_extensibility::load_languages(client, &builtin_types)?);
    cache.transforms = Some(load_extensibility::load_transforms(client, &builtin_types)?);
    cache.operators = Some(load_extensibility::load_operators(
        client,
        &schema_values,
        &builtin_types,
    )?);
    cache.opfamilies = Some(load_extensibility::load_opfamilies(client, &schema_values)?);
    cache.conversions = Some(load_extensibility::load_conversions(
        client,
        &schema_values,
        &builtin_types,
    )?);
    cache.ts_parsers = Some(load_extensibility::load_ts_parsers(client, &schema_values)?);
    cache.ts_templates = Some(load_extensibility::load_ts_templates(
        client,
        &schema_values,
    )?);
    cache.ts_dicts = Some(load_extensibility::load_ts_dicts(client, &schema_values)?);
    cache.ts_configs = Some(load_extensibility::load_ts_configs(client, &schema_values)?);
    cache.view_operator_deps = Some(load_extensibility::load_view_operator_deps(
        client,
        &schema_values,
    )?);
    cache.capability_bits |= crate::_internal::db::cache::CAPABILITY_EXTENSIBILITY;

    // Every loader above is fallible, so reaching this point means each one
    // completed and recorded its own family.
    cache.coverage = coverage.finish();

    // The bootstrap superuser (pg_authid OID 10, `BOOTSTRAP_SUPERUSERID`)
    // receives implicit superuser-issued role grantor attribution on modern
    // PostgreSQL.  Recording its name lets state resolution distinguish it
    // from a session role when replaying unchecked GRANT statements.
    cache.bootstrap_superuser = client
        .query("SELECT rolname FROM pg_roles WHERE oid = 10;", &[])
        .context("Failed to load the bootstrap superuser role")?
        .first()
        .map(|row| row.try_get::<_, String>(0))
        .transpose()
        .context("bootstrap superuser name")?;

    crate::_internal::db::cache::ValidatedDbCache::try_new(cache)
        .map_err(anyhow::Error::msg)
        .context("PostgreSQL catalogs produced a semantically invalid cache baseline")
}

/// Normalize a user-provided schema scope once at the synchronization
/// boundary. PostgreSQL treats an array membership filter as a set, while the
/// cache metadata is ordered and validated for uniqueness; preserving the
/// first occurrence gives callers deterministic search-path behavior without
/// allowing duplicate or empty identities into the durable snapshot.
pub(super) fn normalize_schema_scope(schemas: Option<&[String]>) -> Result<Option<Vec<String>>> {
    let Some(schemas) = schemas else {
        return Ok(None);
    };
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(schemas.len());
    for schema in schemas {
        if schema.is_empty() {
            anyhow::bail!("schema scope must not contain an empty schema identity");
        }
        if seen.insert(schema) {
            normalized.push(schema.clone());
        }
    }
    Ok(Some(normalized))
}
