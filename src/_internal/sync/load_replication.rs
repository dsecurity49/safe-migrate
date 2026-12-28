//! Catalog queries for logical replication publications (`pg_publication`, `pg_publication_rel`, `pg_publication_namespace`)
//! and subscriptions (`pg_subscription`).

use super::*;

/// Load publications, including the PG18 generated-columns setting.
pub(super) fn load_publications(
    client: &mut impl GenericClient,
    pg_version_num: u32,
) -> Result<std::collections::HashMap<String, crate::_internal::model::replication::PublicationState>>
{
    let publication_query = if pg_version_num >= 190_000 {
        r#"
            SELECT p.oid, p.pubname::text AS publication_name,
                   pg_catalog.pg_get_userbyid(p.pubowner) AS owner_name,
                   p.puballtables, p.puballsequences, p.pubinsert, p.pubupdate, p.pubdelete,
                   p.pubtruncate, p.pubviaroot, p.pubgencols::text AS generated_columns
            FROM pg_publication p
            ORDER BY p.oid
        "#
    } else if pg_version_num >= 180_000 {
        r#"
            SELECT p.oid, p.pubname::text AS publication_name,
                   pg_catalog.pg_get_userbyid(p.pubowner) AS owner_name,
                   p.puballtables, FALSE AS puballsequences, p.pubinsert, p.pubupdate, p.pubdelete,
                   p.pubtruncate, p.pubviaroot, p.pubgencols::text AS generated_columns
            FROM pg_publication p
            ORDER BY p.oid
        "#
    } else {
        r#"
            SELECT p.oid, p.pubname::text AS publication_name,
                   pg_catalog.pg_get_userbyid(p.pubowner) AS owner_name,
                   p.puballtables, FALSE AS puballsequences, p.pubinsert, p.pubupdate, p.pubdelete,
                   p.pubtruncate, p.pubviaroot, NULL::text AS generated_columns
            FROM pg_publication p
            ORDER BY p.oid
        "#
    };
    let rows = client
        .query(publication_query, &[])
        .context("Failed to load publications from pg_publication")?;
    let mut names_by_oid = std::collections::HashMap::<u32, String>::new();
    let mut publications = std::collections::HashMap::new();
    for row in rows {
        let oid: u32 = row.try_get("oid").context("publication OID")?;
        let name: String = row
            .try_get("publication_name")
            .context("publication name")?;
        let mut operations = Vec::new();
        for (field, operation) in [
            ("pubinsert", "insert"),
            ("pubupdate", "update"),
            ("pubdelete", "delete"),
            ("pubtruncate", "truncate"),
        ] {
            if row
                .try_get::<_, bool>(field)
                .with_context(|| format!("publication '{name}' {field}"))?
            {
                operations.push(operation);
            }
        }
        let mut params = vec![
            crate::_internal::analysis::facts::AttributeFact {
                name: "publish".to_string(),
                value: Some(operations.join(", ")),
                namespace: None,
            },
            crate::_internal::analysis::facts::AttributeFact {
                name: "publish_via_partition_root".to_string(),
                value: Some(
                    row.try_get::<_, bool>("pubviaroot")
                        .context("publication partition-root mode")?
                        .to_string(),
                ),
                namespace: None,
            },
        ];
        if let Some(generated_columns) = row
            .try_get::<_, Option<String>>("generated_columns")
            .context("publication generated-column mode")?
        {
            let value = match generated_columns.as_str() {
                "n" => "none",
                "s" => "stored",
                other => anyhow::bail!(
                    "publication '{name}' has unknown generated-column mode '{other}'"
                ),
            };
            params.push(crate::_internal::analysis::facts::AttributeFact {
                name: "publish_generated_columns".to_string(),
                value: Some(value.to_string()),
                namespace: None,
            });
        }
        let scope = if row
            .try_get::<_, bool>("puballtables")
            .context("publication all-tables mode")?
        {
            crate::_internal::analysis::facts::PublicationScope::AllTables { except: Vec::new() }
        } else {
            crate::_internal::analysis::facts::PublicationScope::Explicit(Vec::new())
        };
        let all_sequences: bool = row
            .try_get("puballsequences")
            .context("publication all-sequences mode")?;
        names_by_oid.insert(oid, name.clone());
        publications.insert(
            name.clone(),
            crate::_internal::model::replication::PublicationState {
                name,
                owner: Some(row.try_get("owner_name").context("publication owner")?),
                scope,
                params,
                generation: 0,
                all_sequences,
            },
        );
    }

    let relation_query = if pg_version_num >= 190_000 {
        r#"
            SELECT pr.prpubid, n.nspname::text AS schema_name,
                   c.relname::text AS relation_name,
                   c.relkind::text AS relkind,
                   pr.prexcept,
                   pg_catalog.pg_get_expr(pr.prqual, pr.prrelid) AS row_filter,
                   CASE WHEN pr.prattrs IS NULL THEN NULL ELSE ARRAY(
                       SELECT a.attname::text
                       FROM pg_attribute a
                       WHERE a.attrelid = pr.prrelid
                         AND a.attnum = ANY(pr.prattrs::smallint[])
                       ORDER BY array_position(pr.prattrs::smallint[], a.attnum)
                   ) END AS columns
            FROM pg_publication_rel pr
            JOIN pg_class c ON c.oid = pr.prrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            ORDER BY pr.prpubid, pr.oid
        "#
    } else if pg_version_num >= 150_000 {
        r#"
            SELECT pr.prpubid, n.nspname::text AS schema_name,
                   c.relname::text AS relation_name,
                   c.relkind::text AS relkind,
                   FALSE AS prexcept,
                   pg_catalog.pg_get_expr(pr.prqual, pr.prrelid) AS row_filter,
                   CASE WHEN pr.prattrs IS NULL THEN NULL ELSE ARRAY(
                       SELECT a.attname::text
                       FROM pg_attribute a
                       WHERE a.attrelid = pr.prrelid
                         AND a.attnum = ANY(pr.prattrs::smallint[])
                       ORDER BY array_position(pr.prattrs::smallint[], a.attnum)
                   ) END AS columns
            FROM pg_publication_rel pr
            JOIN pg_class c ON c.oid = pr.prrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            ORDER BY pr.prpubid, pr.oid
        "#
    } else {
        r#"
            SELECT pr.prpubid, n.nspname::text AS schema_name,
                   c.relname::text AS relation_name,
                   c.relkind::text AS relkind,
                   FALSE AS prexcept,
                   NULL::text AS row_filter, NULL::text[] AS columns
            FROM pg_publication_rel pr
            JOIN pg_class c ON c.oid = pr.prrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            ORDER BY pr.prpubid, pr.oid
        "#
    };
    for row in client
        .query(relation_query, &[])
        .context("Failed to load publication relation membership")?
    {
        let oid: u32 = row.try_get("prpubid").context("publication relation OID")?;
        let name = names_by_oid.get(&oid).with_context(|| {
            format!("publication relation membership references unknown publication OID {oid}")
        })?;
        let publication = publications
            .get_mut(name)
            .with_context(|| format!("publication '{name}' disappeared during assembly"))?;
        let is_except: bool = row
            .try_get("prexcept")
            .context("publication relation except flag")?;
        if is_except {
            if let crate::_internal::analysis::facts::PublicationScope::AllTables { except } =
                &mut publication.scope
            {
                let schema_name: String = row
                    .try_get("schema_name")
                    .context("publication excluded relation schema")?;
                let rel_name: String = row
                    .try_get("relation_name")
                    .context("publication excluded relation name")?;
                except.push(format_qualified_relation(&schema_name, &rel_name));
            }
            continue;
        }
        let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
            &mut publication.scope
        else {
            continue;
        };
        let relkind: String = row
            .try_get("relkind")
            .context("publication relation kind")?;
        let is_partitioned = relkind == "p";
        objects.push(
            crate::_internal::analysis::facts::PublicationObjectFact::Table {
                name: crate::_internal::ast::identifiers::QualifiedName::new(
                    Some(crate::_internal::ast::identifiers::Ident::new(
                        row.try_get::<_, String>("schema_name")
                            .context("publication relation schema")?,
                        true,
                    )),
                    crate::_internal::ast::identifiers::Ident::new(
                        row.try_get::<_, String>("relation_name")
                            .context("publication relation name")?,
                        true,
                    ),
                ),
                only: !is_partitioned,
                include_partitions: is_partitioned,
                columns: row
                    .try_get("columns")
                    .context("publication relation column list")?,
                row_filter: row
                    .try_get::<_, Option<String>>("row_filter")
                    .context("publication relation row filter")?
                    .map(crate::_internal::analysis::facts::PublicationRowFilter::CatalogSql),
            },
        );
    }

    if pg_version_num >= 150_000 {
        for row in client
            .query(
                r#"
                    SELECT pn.pnpubid, n.nspname::text AS schema_name
                    FROM pg_publication_namespace pn
                    JOIN pg_namespace n ON n.oid = pn.pnnspid
                    ORDER BY pn.pnpubid, pn.oid
                "#,
                &[],
            )
            .context("Failed to load publication schema membership")?
        {
            let oid: u32 = row.try_get("pnpubid").context("publication schema OID")?;
            let name = names_by_oid.get(&oid).with_context(|| {
                format!("publication schema membership references unknown publication OID {oid}")
            })?;
            let publication = publications
                .get_mut(name)
                .with_context(|| format!("publication '{name}' disappeared during assembly"))?;
            let crate::_internal::analysis::facts::PublicationScope::Explicit(objects) =
                &mut publication.scope
            else {
                continue;
            };
            objects.push(
                crate::_internal::analysis::facts::PublicationObjectFact::SchemaTables {
                    schema: row
                        .try_get("schema_name")
                        .context("publication member schema name")?,
                    row_filter: None,
                },
            );
        }
    }
    Ok(publications)
}

/// Execute a catalog query that may fail with `42501` (`insufficient_privilege`)
/// under restricted monitoring roles. Uses a `SAVEPOINT` when running inside an
/// active transaction and gracefully falls back to direct execution when called
/// outside a transaction (`25P01`).
pub(super) fn query_optional_on_privilege(
    client: &mut impl GenericClient,
    savepoint: &str,
    query: &str,
    context_label: &str,
) -> Result<Option<Vec<postgres::Row>>> {
    let has_savepoint = match client.batch_execute(&format!("SAVEPOINT {savepoint};")) {
        Ok(()) => true,
        Err(err)
            if err.as_db_error().is_some_and(|db| {
                db.code() == &postgres::error::SqlState::NO_ACTIVE_SQL_TRANSACTION
            }) =>
        {
            false
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Failed to create savepoint for {context_label}"));
        }
    };

    match client.query(query, &[]) {
        Ok(rows) => {
            if has_savepoint {
                client
                    .batch_execute(&format!("RELEASE SAVEPOINT {savepoint};"))
                    .with_context(|| format!("Failed to release savepoint for {context_label}"))?;
            }
            Ok(Some(rows))
        }
        Err(err)
            if err.as_db_error().is_some_and(|db| {
                db.code() == &postgres::error::SqlState::INSUFFICIENT_PRIVILEGE
            }) =>
        {
            if has_savepoint {
                client
                    .batch_execute(&format!(
                        "ROLLBACK TO SAVEPOINT {savepoint}; RELEASE SAVEPOINT {savepoint};"
                    ))
                    .with_context(|| {
                        format!("Failed to rollback savepoint after insufficient privilege on {context_label}")
                    })?;
            }
            Ok(None)
        }
        Err(err) => {
            if has_savepoint {
                let _ = client.batch_execute(&format!(
                    "ROLLBACK TO SAVEPOINT {savepoint}; RELEASE SAVEPOINT {savepoint};"
                ));
            }
            Err(err).with_context(|| format!("Failed to load {context_label}"))
        }
    }
}

/// Load subscriptions without connection strings, which are never cached.
/// Returns `Ok(None)` if the synchronizing role lacks privilege (`42501`) on `pg_subscription`.
pub(super) fn load_subscriptions(
    client: &mut impl GenericClient,
    pg_version_num: u32,
) -> Result<
    Option<
        std::collections::HashMap<String, crate::_internal::model::replication::SubscriptionState>,
    >,
> {
    // Every version-specific query deliberately omits pg_subscription.subconninfo.
    let query = match pg_version_num {
        190_000.. => {
            r#"
            SELECT s.subname::text AS subscription_name,
                   pg_catalog.pg_get_userbyid(s.subowner) AS owner_name,
                   s.subenabled, s.subbinary, s.subslotname::text,
                   s.subsynccommit, s.subpublications,
                   s.substream::text AS streaming,
                   s.subtwophasestate::text AS two_phase_state,
                   s.subdisableonerr AS disable_on_error,
                   s.subpasswordrequired AS password_required,
                   s.subrunasowner AS run_as_owner,
                   s.subfailover AS failover,
                   s.suborigin AS origin,
                   s.subskiplsn::text AS skip_lsn,
                   s.subretaindeadtuples AS retain_dead_tuples,
                   s.subretentionactive AS retention_active,
                   s.subwalrcvtimeout::text AS wal_receiver_timeout,
                   fs.srvname::text AS server_name
            FROM pg_subscription s
            LEFT JOIN pg_catalog.pg_foreign_server fs ON fs.oid = s.subserver
            WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
            ORDER BY s.oid
        "#
        }
        170_000.. => {
            r#"
            SELECT s.subname::text AS subscription_name,
                   pg_catalog.pg_get_userbyid(s.subowner) AS owner_name,
                   s.subenabled, s.subbinary, s.subslotname::text,
                   s.subsynccommit, s.subpublications,
                   s.substream::text AS streaming,
                   s.subtwophasestate::text AS two_phase_state,
                   s.subdisableonerr AS disable_on_error,
                   s.subpasswordrequired AS password_required,
                   s.subrunasowner AS run_as_owner,
                   s.subfailover AS failover,
                   s.suborigin AS origin,
                   s.subskiplsn::text AS skip_lsn,
                   NULL::bool AS retain_dead_tuples,
                   NULL::bool AS retention_active,
                   NULL::text AS wal_receiver_timeout,
                   NULL::text AS server_name
            FROM pg_subscription s
            WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
            ORDER BY s.oid
        "#
        }
        160_000.. => {
            r#"
            SELECT s.subname::text AS subscription_name,
                   pg_catalog.pg_get_userbyid(s.subowner) AS owner_name,
                   s.subenabled, s.subbinary, s.subslotname::text,
                   s.subsynccommit, s.subpublications,
                   s.substream::text AS streaming,
                   s.subtwophasestate::text AS two_phase_state,
                   s.subdisableonerr AS disable_on_error,
                   s.subpasswordrequired AS password_required,
                   s.subrunasowner AS run_as_owner,
                   NULL::bool AS failover,
                   s.suborigin AS origin,
                   s.subskiplsn::text AS skip_lsn,
                   NULL::bool AS retain_dead_tuples,
                   NULL::bool AS retention_active,
                   NULL::text AS wal_receiver_timeout,
                   NULL::text AS server_name
            FROM pg_subscription s
            WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
            ORDER BY s.oid
        "#
        }
        150_000.. => {
            r#"
            SELECT s.subname::text AS subscription_name,
                   pg_catalog.pg_get_userbyid(s.subowner) AS owner_name,
                   s.subenabled, s.subbinary, s.subslotname::text,
                   s.subsynccommit, s.subpublications,
                   s.substream::text AS streaming,
                   s.subtwophasestate::text AS two_phase_state,
                   s.subdisableonerr AS disable_on_error,
                   NULL::bool AS password_required,
                   NULL::bool AS run_as_owner,
                   NULL::bool AS failover,
                   NULL::text AS origin,
                   s.subskiplsn::text AS skip_lsn,
                   NULL::bool AS retain_dead_tuples,
                   NULL::bool AS retention_active,
                   NULL::text AS wal_receiver_timeout,
                   NULL::text AS server_name
            FROM pg_subscription s
            WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
            ORDER BY s.oid
        "#
        }
        _ => {
            r#"
            SELECT s.subname::text AS subscription_name,
                   pg_catalog.pg_get_userbyid(s.subowner) AS owner_name,
                   s.subenabled, s.subbinary, s.subslotname::text,
                   s.subsynccommit, s.subpublications,
                   s.substream::text AS streaming,
                   NULL::text AS two_phase_state,
                   NULL::bool AS disable_on_error,
                   NULL::bool AS password_required,
                   NULL::bool AS run_as_owner,
                   NULL::bool AS failover,
                   NULL::text AS origin,
                   NULL::text AS skip_lsn,
                   NULL::bool AS retain_dead_tuples,
                   NULL::bool AS retention_active,
                   NULL::text AS wal_receiver_timeout,
                   NULL::text AS server_name
            FROM pg_subscription s
            WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
            ORDER BY s.oid
        "#
        }
    };
    let Some(rows) = query_optional_on_privilege(
        client,
        "sm_v12_4_subscriptions",
        query,
        "non-secret subscription metadata",
    )?
    else {
        return Ok(None);
    };
    let subs =
        rows.into_iter()
            .map(|row| {
                let name: String = row
                    .try_get("subscription_name")
                    .context("subscription name")?;
                let streaming_code: String = row
                    .try_get("streaming")
                    .with_context(|| format!("subscription '{name}' streaming mode"))?;
                let streaming = subscription_streaming_from_pg(&streaming_code)
                    .with_context(|| format!("subscription '{name}' streaming mode"))?;
                let mut params = vec![
                    crate::_internal::analysis::facts::AttributeFact {
                        name: "binary".to_string(),
                        value: Some(
                            row.try_get::<_, bool>("subbinary")
                                .with_context(|| format!("subscription '{name}' binary mode"))?
                                .to_string(),
                        ),
                        namespace: None,
                    },
                    crate::_internal::analysis::facts::AttributeFact {
                        name: "streaming".to_string(),
                        value: Some(streaming.to_string()),
                        namespace: None,
                    },
                    crate::_internal::analysis::facts::AttributeFact {
                        name: "synchronous_commit".to_string(),
                        value: Some(row.try_get("subsynccommit").with_context(|| {
                            format!("subscription '{name}' synchronous_commit")
                        })?),
                        namespace: None,
                    },
                ];
                let two_phase = row
                    .try_get::<_, Option<String>>("two_phase_state")
                    .with_context(|| format!("subscription '{name}' two-phase state"))?
                    .map(|state| subscription_two_phase_from_pg(&state).map(str::to_string))
                    .transpose()?;
                let mut push_param = |param_name: &str, value: Option<String>| {
                    if let Some(value) = value {
                        params.push(crate::_internal::analysis::facts::AttributeFact {
                            name: param_name.to_string(),
                            value: Some(value),
                            namespace: None,
                        });
                    }
                };
                push_param("two_phase", two_phase);
                for (field, param_name) in [
                    ("disable_on_error", "disable_on_error"),
                    ("password_required", "password_required"),
                    ("run_as_owner", "run_as_owner"),
                    ("failover", "failover"),
                ] {
                    push_param(
                        param_name,
                        row.try_get::<_, Option<bool>>(field)
                            .with_context(|| format!("subscription '{name}' {field}"))?
                            .map(|value| value.to_string()),
                    );
                }
                push_param(
                    "origin",
                    row.try_get("origin")
                        .with_context(|| format!("subscription '{name}' origin"))?,
                );
                push_param(
                    "skip_lsn",
                    row.try_get::<_, Option<String>>("skip_lsn")
                        .with_context(|| format!("subscription '{name}' skip LSN"))?
                        .filter(|lsn| lsn != "0/0"),
                );
                push_param(
                    "retain_dead_tuples",
                    row.try_get::<_, Option<bool>>("retain_dead_tuples")
                        .with_context(|| format!("subscription '{name}' retain_dead_tuples"))?
                        .map(|value| value.to_string()),
                );
                push_param(
                    "wal_receiver_timeout",
                    row.try_get::<_, Option<String>>("wal_receiver_timeout")
                        .with_context(|| format!("subscription '{name}' wal_receiver_timeout"))?,
                );
                let connection = match row
                    .try_get::<_, Option<String>>("server_name")
                    .with_context(|| format!("subscription '{name}' server_name"))?
                {
                    Some(server) => {
                        crate::_internal::analysis::facts::ConnectionTarget::Server(Some(server))
                    }
                    None => crate::_internal::analysis::facts::ConnectionTarget::Redacted,
                };
                Ok((
                    name.clone(),
                    crate::_internal::model::replication::SubscriptionState {
                        name,
                        owner: Some(row.try_get("owner_name").context("subscription owner")?),
                        connection,
                        publications: row
                            .try_get("subpublications")
                            .context("subscription publication names")?,
                        params: Some(params),
                        enabled: row
                            .try_get("subenabled")
                            .context("subscription enabled state")?,
                        slot_name: row
                            .try_get("subslotname")
                            .context("subscription slot name")?,
                        generation: 0,
                    },
                ))
            })
            .collect::<Result<_>>()?;
    Ok(Some(subs))
}

pub(super) fn build_publication_rel_columns_sql(pg_version_num: u32) -> String {
    let except_filter = if pg_version_num >= 190_000 {
        "AND NOT pr.prexcept"
    } else {
        ""
    };
    format!(
        r#"
        SELECT DISTINCT
            p.pubname::text AS publication_name,
            n.nspname::text AS schema_name,
            c.relname::text AS relation_name,
            a.attname::text AS column_name
        FROM pg_publication_rel pr
        JOIN pg_publication p ON p.oid = pr.prpubid
        JOIN pg_class c ON c.oid = pr.prrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = pr.prrelid AND NOT a.attisdropped
        WHERE a.attnum IN (
            SELECT d.refobjsubid
            FROM pg_depend d
            WHERE d.classid = 'pg_catalog.pg_publication_rel'::regclass
              AND d.objid = pr.oid
              AND d.refclassid = 'pg_catalog.pg_class'::regclass
              AND d.refobjid = pr.prrelid
              AND d.refobjsubid > 0
            UNION
            SELECT unnest(pr.prattrs::smallint[])
        )
        {except_filter}
        ORDER BY 1, 2, 3, 4
    "#
    )
}

/// Load PG 15+ column dependencies for `pg_publication_rel` (`prqual` row filters and `prattrs` column lists).
pub(super) fn load_publication_rel_columns(
    client: &mut impl GenericClient,
    pg_version_num: u32,
) -> Result<std::collections::BTreeMap<(String, ObjectId), std::collections::BTreeSet<String>>> {
    if pg_version_num < 150_000 {
        return Ok(std::collections::BTreeMap::new());
    }
    let query = build_publication_rel_columns_sql(pg_version_num);
    let mut map: std::collections::BTreeMap<
        (String, ObjectId),
        std::collections::BTreeSet<String>,
    > = std::collections::BTreeMap::new();
    for row in client
        .query(&query, &[])
        .context("Failed to load publication relation column dependencies")?
    {
        let pub_name: String = row
            .try_get("publication_name")
            .context("publication name")?;
        let schema: String = row.try_get("schema_name").context("relation schema")?;
        let rel: String = row.try_get("relation_name").context("relation name")?;
        let col: String = row.try_get("column_name").context("column name")?;
        map.entry((pub_name, ObjectId::new(schema, rel)))
            .or_default()
            .insert(col);
    }
    Ok(map)
}

/// Load logical replication slots for the current database from `pg_replication_slots`.
/// Returns `Ok(None)` if the synchronizing role lacks `SELECT` privilege (`42501`).
pub(super) fn load_logical_replication_slots(
    client: &mut impl GenericClient,
) -> Result<Option<Vec<crate::_internal::db::cache::LogicalReplicationSlotCache>>> {
    let query = r#"
        SELECT
            slot_name::text AS slot_name,
            plugin::text AS plugin,
            slot_type::text AS slot_type,
            database::text AS database,
            temporary,
            active,
            restart_lsn::text AS restart_lsn,
            confirmed_flush_lsn::text AS confirmed_flush_lsn
        FROM pg_replication_slots
        WHERE slot_type = 'logical'
          AND database = current_database()
        ORDER BY slot_name
    "#;
    let Some(rows) =
        query_optional_on_privilege(client, "sm_v12_4_slots", query, "logical replication slots")?
    else {
        return Ok(None);
    };
    let slots = rows
        .into_iter()
        .map(|row| {
            Ok(crate::_internal::db::cache::LogicalReplicationSlotCache {
                slot_name: row.try_get("slot_name").context("slot_name")?,
                plugin: row.try_get("plugin").context("plugin")?,
                slot_type: row.try_get("slot_type").context("slot_type")?,
                database: row.try_get("database").context("database")?,
                temporary: row.try_get("temporary").context("temporary")?,
                active: row.try_get("active").context("active")?,
                restart_lsn: row.try_get("restart_lsn").context("restart_lsn")?,
                confirmed_flush_lsn: row
                    .try_get("confirmed_flush_lsn")
                    .context("confirmed_flush_lsn")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(slots))
}

/// Load subscription relation sync states from `pg_subscription_rel`.
/// Returns `Ok(None)` if the synchronizing role lacks privilege (`42501`).
pub(super) fn load_subscription_relations(
    client: &mut impl GenericClient,
) -> Result<
    Option<
        std::collections::BTreeMap<String, Vec<crate::_internal::db::cache::SubscriptionRelCache>>,
    >,
> {
    let query = r#"
        SELECT
            s.subname::text AS subscription_name,
            n.nspname::text AS schema_name,
            c.relname::text AS relation_name,
            sr.srsubstate::text AS sub_state
        FROM pg_subscription_rel sr
        JOIN pg_subscription s ON s.oid = sr.srsubid
        JOIN pg_class c ON c.oid = sr.srrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())
        ORDER BY s.subname, n.nspname, c.relname
    "#;
    let Some(rows) =
        query_optional_on_privilege(client, "sm_v12_4_sub_rels", query, "subscription relations")?
    else {
        return Ok(None);
    };
    let mut map: std::collections::BTreeMap<
        String,
        Vec<crate::_internal::db::cache::SubscriptionRelCache>,
    > = std::collections::BTreeMap::new();
    for row in rows {
        let sub_name: String = row
            .try_get("subscription_name")
            .context("subscription_name")?;
        let schema: String = row.try_get("schema_name").context("schema_name")?;
        let rel: String = row.try_get("relation_name").context("relation_name")?;
        let state: String = row.try_get("sub_state").context("sub_state")?;
        map.entry(sub_name)
            .or_default()
            .push(crate::_internal::db::cache::SubscriptionRelCache {
                relation: ObjectId::new(schema, rel),
                state,
            });
    }
    Ok(Some(map))
}

pub(super) fn format_qualified_relation(schema: &str, relation: &str) -> String {
    format!(
        "{}.{}",
        load_namespaces::quote_ident(schema),
        load_namespaces::quote_ident(relation)
    )
}
