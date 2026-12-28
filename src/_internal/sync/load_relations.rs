//! Catalog queries for `pg_class`, `pg_attribute`, `pg_policy`, `pg_rewrite`, `pg_statistic_ext`,
//! and relation ACL privileges (`relacl`).

use super::*;

/// Load relations and columns in scope, plus foreign-key endpoints.
pub(super) fn load_relations_and_columns(
    client: &mut impl GenericClient,
    schemas: Option<&[String]>,
    schema_values: &Option<Vec<String>>,
    schema_filter_with_fk: &str,
) -> Result<std::collections::HashMap<ObjectId, RelationState>> {
    let relation_query = format!(
        "
        SELECT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            c.relkind AS relation_kind,
            c.relpersistence AS persistence,
            c.relrowsecurity AS row_security,
            c.relforcerowsecurity AS force_row_security,
            (c.reltoastrelid <> 0) AS has_toast_table,
            CASE c.relreplident
                WHEN 'd' THEN 'DEFAULT'
                WHEN 'n' THEN 'NOTHING'
                WHEN 'f' THEN 'FULL'
                WHEN 'i' THEN CASE
                    WHEN replica_index.relname IS NULL THEN 'USING INDEX'
                    ELSE 'USING INDEX ' || replica_index.relname
                END
                ELSE NULL
            END AS replica_identity,
            type_namespace.nspname AS typed_table_type_schema,
            table_type.typname AS typed_table_type_name,
            c.reloptions AS relation_options,
            ts.spcname AS tablespace,
            am.amname AS access_method,
            cluster_index.relname AS cluster_index,
            pg_catalog.pg_get_userbyid(c.relowner) AS owner_name,
            CASE WHEN c.reltuples < 0 THEN -1 ELSE c.reltuples::bigint END AS estimated_rows,
            c.relpages::bigint AS relpages,
            to_char(s.last_analyze, 'YYYY-MM-DD HH24:MI:SS') AS last_analyze,
            to_char(s.last_autoanalyze, 'YYYY-MM-DD HH24:MI:SS') AS last_autoanalyze,
            p.partstrat::text AS partition_strategy,
            pg_catalog.pg_get_partkeydef(c.oid) AS partition_key,
            pg_catalog.pg_get_expr(c.relpartbound, c.oid) AS partition_bound,
            pg_catalog.pg_get_partition_constraintdef(c.oid) AS partition_constraint,
            CASE WHEN c.relkind = 'm' THEN c.relispopulated ELSE NULL END AS is_populated
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        LEFT JOIN pg_tablespace ts ON ts.oid = c.reltablespace
        LEFT JOIN pg_am am ON am.oid = c.relam
        LEFT JOIN pg_type table_type ON table_type.oid = c.reloftype
        LEFT JOIN pg_namespace type_namespace ON type_namespace.oid = table_type.typnamespace
        LEFT JOIN pg_index cluster_i ON cluster_i.indrelid = c.oid AND cluster_i.indisclustered
        LEFT JOIN pg_class cluster_index ON cluster_index.oid = cluster_i.indexrelid
        LEFT JOIN pg_index replica_i ON replica_i.indrelid = c.oid AND replica_i.indisreplident
        LEFT JOIN pg_class replica_index ON replica_index.oid = replica_i.indexrelid
        LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
        LEFT JOIN pg_partitioned_table p ON p.partrelid = c.oid
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk};
    "
    );
    let rows = client
        .query(&relation_query, &[schema_values])
        .context("Failed to load relations and statistics from pg_class")?;
    let mut relations = std::collections::HashMap::new();
    for row in rows {
        let schema_name: String = row.try_get("schema_name").context("relation schema")?;
        let relation_name: String = row.try_get("relation_name").context("relation name")?;
        let relkind: i8 = row.try_get("relation_kind").context("relation kind")?;
        let persistence_char: i8 = row.try_get("persistence").context("relation persistence")?;
        let row_security: bool = row
            .try_get("row_security")
            .context("relation row security")?;
        let force_row_security: bool = row
            .try_get("force_row_security")
            .context("relation forced row security")?;
        let replica_identity: Option<String> = row
            .try_get("replica_identity")
            .context("relation replica identity")?;
        let typed_table_type_schema: Option<String> = row
            .try_get("typed_table_type_schema")
            .context("typed-table type schema")?;
        let typed_table_type_name: Option<String> = row
            .try_get("typed_table_type_name")
            .context("typed-table type name")?;
        let relation_options: Option<Vec<String>> = row
            .try_get("relation_options")
            .context("relation options")?;
        let tablespace: Option<String> =
            row.try_get("tablespace").context("relation tablespace")?;
        let access_method: Option<String> = row
            .try_get("access_method")
            .context("relation access method")?;
        let cluster_index: Option<String> = row
            .try_get("cluster_index")
            .context("relation cluster index")?;
        let owner_name: String = row.try_get("owner_name").context("relation owner")?;
        let raw_rows: i64 = row
            .try_get("estimated_rows")
            .context("relation estimated row count")?;
        let relpages: i64 = row.try_get("relpages").context("relation page count")?;
        let last_analyze: Option<String> = row
            .try_get("last_analyze")
            .context("relation last-analyze timestamp")?;
        let last_autoanalyze: Option<String> = row
            .try_get("last_autoanalyze")
            .context("relation last-autoanalyze timestamp")?;
        let is_populated: Option<bool> = row
            .try_get("is_populated")
            .context("materialized-view population state")?;

        let object_id = ObjectId::new(&schema_name, &relation_name);
        let kind = relation_kind_from_pg(relkind as u8)
            .with_context(|| format!("relation '{}' kind", object_id))?;
        let persistence = persistence_from_pg(persistence_char as u8)
            .with_context(|| format!("relation '{}' persistence", object_id))?;
        let estimated_rows = if raw_rows < 0 {
            None
        } else {
            Some(raw_rows as u64)
        };
        let mut state = RelationState::new(
            object_id.clone(),
            relation_owner_id(owner_name),
            0,
            estimated_rows,
            kind,
            persistence,
            0,
        );
        state.relpages = if relpages < 0 {
            None
        } else {
            Some(relpages as u64)
        };
        state.last_analyze = last_analyze;
        state.last_autoanalyze = last_autoanalyze;
        let partition_strategy: Option<String> = row
            .try_get("partition_strategy")
            .context("relation partition strategy")?;
        state.partition_type = partition_strategy_from_pg(partition_strategy.as_deref())
            .with_context(|| format!("relation '{}' partition strategy", object_id))?;
        state.is_populated = is_populated;
        state.has_toast_table = Some(
            row.try_get::<_, bool>("has_toast_table")
                .context("relation TOAST table presence")?,
        );
        state.partition_by = row
            .try_get::<_, Option<String>>("partition_key")?
            .map(|key| format!("PARTITION BY {key}"));
        state.partition_bound = row.try_get("partition_bound")?;
        state.partition_constraint = row.try_get("partition_constraint")?;
        state.row_security = Some(row_security);
        state.force_row_security = Some(force_row_security);
        state.replica_identity = replica_identity;
        state.of_type = match (typed_table_type_schema, typed_table_type_name) {
            (Some(schema), Some(name)) => Some(ObjectId::new(schema, name)),
            (None, None) => None,
            _ => anyhow::bail!("PostgreSQL returned incomplete typed-table type identity"),
        };
        state.table_options = catalog_options(relation_options, "relation")
            .with_context(|| format!("relation '{}' options", object_id))?;
        state.tablespace = tablespace;
        state.access_method = access_method;
        state.cluster_index = cluster_index;
        if let Some(scoped_schemas) = schemas
            && !scoped_schemas.contains(&schema_name)
        {
            state.mark_fk_dependency();
        }
        relations.insert(object_id, state);
    }

    let column_query = format!(
        "
        WITH parent_rels AS (
            SELECT DISTINCT inhparent AS oid FROM pg_inherits
        ),
        ranked_stats AS (
            SELECT DISTINCT ON (s.schemaname, s.tablename, s.attname)
                s.schemaname,
                s.tablename,
                s.attname,
                s.avg_width,
                s.null_frac,
                s.n_distinct,
                s.most_common_vals,
                s.most_common_freqs,
                s.histogram_bounds
            FROM pg_stats s
            JOIN pg_namespace n ON n.nspname = s.schemaname
            JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = s.tablename
            LEFT JOIN parent_rels pr ON pr.oid = c.oid
            WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
              AND n.nspname <> 'information_schema'
              {schema_filter_with_fk}
            ORDER BY
                s.schemaname,
                s.tablename,
                s.attname,
                (s.inherited = (c.relkind = 'p' OR pr.oid IS NOT NULL)) DESC,
                s.inherited DESC
        )
        SELECT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            a.attname AS column_name,
            CASE WHEN type_ns.nspname <> 'pg_catalog'
                       AND pg_catalog.pg_type_is_visible(a.atttypid)
                 THEN quote_ident(type_ns.nspname) || '.' || pg_catalog.format_type(a.atttypid, a.atttypmod)
                 ELSE pg_catalog.format_type(a.atttypid, a.atttypmod)
            END AS type_name,
            a.attnotnull AS not_null,
            s.avg_width AS avg_width,
            pg_get_expr(ad.adbin, ad.adrelid) AS default_expr_text,
            a.atttypmod AS type_modifier,
            a.attstorage::text AS storage,
            NULLIF(a.attcompression::text, '') AS compression,
            a.attstattarget::integer AS statistics_target,
            a.attoptions AS column_options,
            a.attinhcount::integer AS inheritance_count,
            a.attislocal AS is_local,
            NULLIF(a.attgenerated::text, '') AS generated_kind,
            NULLIF(a.attidentity::text, '') AS identity_generation,
            s.null_frac::real AS stat_null_frac,
            s.n_distinct::real AS stat_n_distinct,
            column_type.typdelim::text AS type_delim,
            s.most_common_vals::text AS stat_mcv_vals,
            s.most_common_freqs AS stat_mcv_freqs,
            s.histogram_bounds::text AS stat_histogram_bounds
        FROM pg_attribute a
        JOIN pg_type column_type ON column_type.oid = a.atttypid
        JOIN pg_namespace type_ns ON type_ns.oid = column_type.typnamespace
        JOIN pg_class c ON a.attrelid = c.oid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        LEFT JOIN ranked_stats s
          ON s.schemaname = n.nspname
         AND s.tablename = c.relname
         AND s.attname = a.attname
        LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
        WHERE a.attnum > 0 AND NOT a.attisdropped
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk}
        -- Composite-type fields are ordered by pg_attribute.attnum.  Keep the
        -- relation projection in that same order so typed-table layout
        -- validation does not depend on PostgreSQL's join plan.
        ORDER BY n.nspname, c.relname, a.attnum;
    "
    );
    let rows = client
        .query(&column_query, &[schema_values])
        .context("Failed to load relation columns from pg_attribute")?;
    for row in rows {
        let relation_id = ObjectId::new(
            row.try_get::<_, String>("schema_name")
                .context("column relation schema")?,
            row.try_get::<_, String>("relation_name")
                .context("column relation name")?,
        );
        let relation = relations.get_mut(&relation_id).with_context(|| {
            format!(
                "column catalog row references relation '{}' omitted by the relation loader",
                relation_id
            )
        })?;
        let column_name: String = row.try_get("column_name").context("column name")?;
        let identity_generation: Option<String> = row
            .try_get("identity_generation")
            .context("column identity generation")?;
        if let Some(code) = identity_generation {
            let mut chars = code.chars();
            let generation = chars
                .next()
                .filter(|_| chars.next().is_none())
                .and_then(crate::_internal::model::relation::IdentityGeneration::from_pg_code)
                .with_context(|| {
                    format!(
                        "column '{}.{}' identity generation",
                        relation_id, column_name
                    )
                })?;
            relation
                .identity_columns
                .insert(column_name.clone(), generation);
        }
        let generated_kind: Option<String> = row
            .try_get("generated_kind")
            .context("column generated kind")?;
        let expression_text: Option<String> = row
            .try_get("default_expr_text")
            .context("column expression")?;
        if let Some(code) = generated_kind.as_deref() {
            let mut chars = code.chars();
            let kind = chars
                .next()
                .filter(|_| chars.next().is_none())
                .and_then(crate::_internal::model::relation::GeneratedColumnKind::from_pg_code)
                .with_context(|| {
                    format!("column '{}.{}' generated kind", relation_id, column_name)
                })?;
            relation.generated_columns.insert(
                column_name.clone(),
                crate::_internal::model::relation::GeneratedColumnState {
                    kind,
                    expression: expression_text.clone(),
                },
            );
        }
        relation.column_inheritance.insert(
            column_name.clone(),
            crate::_internal::model::relation::ColumnInheritance {
                parent_count: u32::try_from(row.try_get::<_, i32>("inheritance_count")?)
                    .context("negative column inheritance count")?,
                is_local: row.try_get("is_local")?,
            },
        );
        relation
            .columns
            .push(crate::_internal::model::column::Column {
                name: column_name,
                data_type: Some(row.try_get("type_name").context("column type")?),
                type_id: None,
                is_nullable: !row
                    .try_get::<_, bool>("not_null")
                    .context("column nullability")?,
                default: None,
                avg_width: row.try_get("avg_width").context("column average width")?,
                default_expr_text: generated_kind
                    .is_none()
                    .then_some(expression_text)
                    .flatten(),
                type_modifier: row
                    .try_get("type_modifier")
                    .context("column type modifier")?,
                storage: column_storage_from_pg(
                    &row.try_get::<_, String>("storage")
                        .context("column storage")?,
                )
                .context("column storage")
                .map(Some)?,
                compression: column_compression_from_pg(
                    row.try_get::<_, Option<String>>("compression")
                        .context("column compression")?
                        .as_deref(),
                )
                .context("column compression")?,
                statistics_target: row
                    .try_get("statistics_target")
                    .context("column statistics target")?,
                options: catalog_options(
                    row.try_get("column_options").context("column options")?,
                    "column",
                )
                .with_context(|| format!("column options on relation '{}'", relation_id))?,
                generated: Some(generated_kind.is_some()),
            });
        let null_frac: Option<f32> = row
            .try_get("stat_null_frac")
            .context("column stat_null_frac")?;
        let n_distinct: Option<f32> = row
            .try_get("stat_n_distinct")
            .context("column stat_n_distinct")?;
        let type_delim: char = row
            .try_get::<_, Option<String>>("type_delim")
            .context("column type_delim")?
            .and_then(|s| s.chars().next())
            .unwrap_or(',');
        let mcv_vals = row
            .try_get::<_, Option<String>>("stat_mcv_vals")
            .context("column stat_mcv_vals")?
            .map(|raw| parse_pg_array_text_with_delim(&raw, type_delim))
            .unwrap_or_default();
        let mcv_freqs: Vec<f32> = row
            .try_get::<_, Option<Vec<f32>>>("stat_mcv_freqs")
            .context("column stat_mcv_freqs")?
            .unwrap_or_default();
        let histogram_bounds = row
            .try_get::<_, Option<String>>("stat_histogram_bounds")
            .context("column stat_histogram_bounds")?
            .map(|raw| parse_pg_array_text_with_delim(&raw, type_delim))
            .unwrap_or_default();
        let mut col_stats = crate::_internal::model::column::ColumnStatsCache {
            null_frac,
            n_distinct,
            most_common_vals: mcv_vals,
            most_common_freqs: mcv_freqs,
            histogram_bounds,
        };
        col_stats.canonicalize();
        if !col_stats.is_empty()
            && let Some(last_col) = relation.columns.last()
        {
            relation
                .column_stats
                .insert(last_col.name.clone(), col_stats);
        }
    }

    let statistics_query = format!(
        "
        SELECT
            n.nspname AS table_schema,
            c.relname AS table_name,
            stats_ns.nspname AS statistics_schema,
            stats.stxname AS statistics_name,
            ARRAY(SELECT kind::text FROM unnest(stats.stxkind) AS kind) AS kinds,
            ARRAY(
                SELECT attribute.attname
                FROM (
                    SELECT key.attnum
                    FROM unnest(stats.stxkeys::smallint[]) AS key(attnum)
                    UNION
                    SELECT dependency.refobjsubid::smallint
                    FROM pg_depend dependency
                    WHERE dependency.classid = 'pg_statistic_ext'::regclass
                      AND dependency.objid = stats.oid
                      AND dependency.refclassid = 'pg_class'::regclass
                      AND dependency.refobjid = stats.stxrelid
                      AND dependency.refobjsubid > 0
                ) AS key
                JOIN pg_attribute attribute
                  ON attribute.attrelid = stats.stxrelid
                 AND attribute.attnum = key.attnum
                ORDER BY attribute.attname
            ) AS columns,
            pg_get_expr(stats.stxexprs, stats.stxrelid, false) AS expressions,
            stats.stxstattarget::integer AS statistics_target,
            pg_catalog.pg_get_userbyid(stats.stxowner) AS owner_name
        FROM pg_statistic_ext stats
        JOIN pg_class c ON c.oid = stats.stxrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_namespace stats_ns ON stats_ns.oid = stats.stxnamespace
        WHERE n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk}
        ORDER BY stats_ns.nspname, stats.stxname;
        "
    );
    for row in client
        .query(&statistics_query, &[schema_values])
        .context("Failed to load extended statistics from pg_statistic_ext")?
    {
        let relation_id = ObjectId::new(
            row.try_get::<_, String>("table_schema")
                .context("extended statistics table schema")?,
            row.try_get::<_, String>("table_name")
                .context("extended statistics table name")?,
        );
        let statistics_id = ObjectId::new(
            row.try_get::<_, String>("statistics_schema")
                .context("extended statistics schema")?,
            row.try_get::<_, String>("statistics_name")
                .context("extended statistics name")?,
        );
        let relation = relations.get_mut(&relation_id).with_context(|| {
            format!(
                "extended statistics '{}' reference omitted relation '{}'",
                statistics_id, relation_id
            )
        })?;
        relation.extended_statistics.insert(
            statistics_id.clone(),
            crate::_internal::model::relation::ExtendedStatisticsState {
                id: statistics_id,
                kinds: row.try_get("kinds").context("extended statistics kinds")?,
                columns: row
                    .try_get("columns")
                    .context("extended statistics columns")?,
                expressions: row
                    .try_get("expressions")
                    .context("extended statistics expressions")?,
                target: row
                    .try_get("statistics_target")
                    .context("extended statistics target")?,
                owner: Some(relation_owner_id(
                    row.try_get::<_, String>("owner_name")
                        .context("extended statistics owner")?,
                )),
            },
        );
    }
    Ok(relations)
}

pub(super) struct RelationDecoration {
    pub(super) relation_id: ObjectId,
    pub(super) triggers: Vec<String>,
    pub(super) policies: Vec<String>,
    pub(super) policy_commands:
        std::collections::HashMap<String, crate::_internal::analysis::facts::PolicyCommand>,
    pub(super) policy_permissive: std::collections::HashMap<String, bool>,
    pub(super) policy_columns: std::collections::HashMap<String, std::collections::HashSet<String>>,
    pub(super) rules:
        std::collections::HashMap<String, crate::_internal::model::relation::RuleEnableMode>,
}

pub(super) struct RelationGrant {
    pub(super) relation_id: ObjectId,
    pub(super) grantor: ObjectId,
    pub(super) grantee: ObjectId,
    pub(super) privilege: crate::_internal::model::relation::Privilege,
    pub(super) is_grantable: bool,
}

/// Load relation triggers, policies, rules, and grants.
pub(super) fn load_relation_decorations(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    schema_filter_with_fk: &str,
) -> Result<(Vec<RelationDecoration>, Vec<RelationGrant>)> {
    let mut by_relation: std::collections::BTreeMap<ObjectId, RelationDecoration> =
        std::collections::BTreeMap::new();
    fn entry_for(
        map: &mut std::collections::BTreeMap<ObjectId, RelationDecoration>,
        relation_id: ObjectId,
    ) -> &mut RelationDecoration {
        map.entry(relation_id.clone())
            .or_insert_with(|| RelationDecoration {
                relation_id,
                triggers: Vec::new(),
                policies: Vec::new(),
                policy_commands: std::collections::HashMap::new(),
                policy_permissive: std::collections::HashMap::new(),
                policy_columns: std::collections::HashMap::new(),
                rules: std::collections::HashMap::new(),
            })
    }

    let trigger_query = format!(
        "
        SELECT DISTINCT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            t.tgname AS trigger_name
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE NOT t.tgisinternal
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk}
        ORDER BY n.nspname, c.relname, t.tgname;
        "
    );
    for row in client
        .query(&trigger_query, &[schema_values])
        .context("Failed to load relation triggers")?
    {
        let relation_id = ObjectId::new(
            row.try_get::<_, String>("schema_name")
                .context("trigger relation schema")?,
            row.try_get::<_, String>("relation_name")
                .context("trigger relation name")?,
        );
        let trigger_name: String = row
            .try_get("trigger_name")
            .context("relation trigger name")?;
        entry_for(&mut by_relation, relation_id)
            .triggers
            .push(trigger_name);
    }

    let policy_query = format!(
        "
        SELECT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            pol.polname AS policy_name,
            pol.polcmd::text AS policy_cmd,
            pol.polpermissive AS policy_permissive
        FROM pg_policy pol
        JOIN pg_class c ON c.oid = pol.polrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk}
        ORDER BY n.nspname, c.relname, pol.oid;
        "
    );
    for row in client
        .query(&policy_query, &[schema_values])
        .context("Failed to load relation policies")?
    {
        let relation_id = ObjectId::new(
            row.try_get::<_, String>("schema_name")
                .context("policy relation schema")?,
            row.try_get::<_, String>("relation_name")
                .context("policy relation name")?,
        );
        let policy_name: String = row.try_get("policy_name").context("relation policy name")?;
        let policy_cmd_code: String = row
            .try_get("policy_cmd")
            .context("relation policy command")?;
        let permissive: bool = row
            .try_get("policy_permissive")
            .context("relation policy permissive flag")?;
        let mut chars = policy_cmd_code.chars();
        let cmd = chars
            .next()
            .filter(|_| chars.next().is_none())
            .and_then(crate::_internal::analysis::facts::PolicyCommand::from_pg_code)
            .with_context(|| format!("policy '{policy_name}' command code"))?;
        let dec = entry_for(&mut by_relation, relation_id);
        dec.policies.push(policy_name.clone());
        dec.policy_commands.insert(policy_name.clone(), cmd);
        dec.policy_permissive.insert(policy_name, permissive);
    }

    let policy_dep_query = format!(
        "
        SELECT DISTINCT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            pol.polname AS policy_name,
            a.attname AS column_name
        FROM pg_policy pol
        JOIN pg_class c ON c.oid = pol.polrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_depend d
          ON d.classid = 'pg_policy'::regclass
         AND d.objid = pol.oid
         AND d.refclassid = 'pg_class'::regclass
         AND d.refobjid = c.oid
         AND d.refobjsubid > 0
        JOIN pg_attribute a
          ON a.attrelid = c.oid
         AND a.attnum = d.refobjsubid
         AND NOT a.attisdropped
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk}
        ORDER BY n.nspname, c.relname, pol.polname, a.attname;
        "
    );
    for row in client
        .query(&policy_dep_query, &[schema_values])
        .context("Failed to load relation policy column dependencies")?
    {
        let relation_id = ObjectId::new(
            row.try_get::<_, String>("schema_name")
                .context("policy dep relation schema")?,
            row.try_get::<_, String>("relation_name")
                .context("policy dep relation name")?,
        );
        let policy_name: String = row.try_get("policy_name").context("policy dep name")?;
        let column_name: String = row.try_get("column_name").context("policy dep column")?;
        entry_for(&mut by_relation, relation_id)
            .policy_columns
            .entry(policy_name)
            .or_default()
            .insert(column_name);
    }

    let rule_query = format!(
        "
        SELECT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            r.rulename AS rule_name,
            r.ev_enabled::text AS rule_mode
        FROM pg_rewrite r
        JOIN pg_class c ON c.oid = r.ev_class
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE r.rulename <> '_RETURN'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk}
        ORDER BY n.nspname, c.relname, r.oid;
        "
    );
    for row in client
        .query(&rule_query, &[schema_values])
        .context("Failed to load relation rules")?
    {
        let relation_id = ObjectId::new(
            row.try_get::<_, String>("schema_name")
                .context("rule relation schema")?,
            row.try_get::<_, String>("relation_name")
                .context("rule relation name")?,
        );
        let rule_name: String = row.try_get("rule_name").context("relation rule name")?;
        let rule_mode_code: String = row.try_get("rule_mode").context("relation rule mode")?;
        let mut chars = rule_mode_code.chars();
        let mode = chars
            .next()
            .filter(|_| chars.next().is_none())
            .and_then(crate::_internal::model::relation::RuleEnableMode::from_pg_code)
            .with_context(|| format!("rule '{rule_name}' enable mode"))?;
        entry_for(&mut by_relation, relation_id)
            .rules
            .insert(rule_name, mode);
    }

    let decorations: Vec<RelationDecoration> = by_relation.into_values().collect();

    let acl_query = format!(
        "
        SELECT
            n.nspname AS schema_name,
            c.relname AS relation_name,
            CASE
                WHEN acl.grantee = 0 THEN 'public'
                ELSE pg_catalog.pg_get_userbyid(acl.grantee)
            END AS grantee,
            pg_catalog.pg_get_userbyid(acl.grantor) AS grantor,
            acl.privilege_type,
            acl.is_grantable
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          AND acl.grantee <> c.relowner
          {schema_filter_with_fk};
        "
    );
    let grants = client
        .query(&acl_query, &[schema_values])
        .context("Failed to load explicit relation privileges")?
        .into_iter()
        .map(|row| {
            let privilege_type: String = row
                .try_get("privilege_type")
                .context("relation privilege type")?;
            let privilege = match privilege_type.as_str() {
                "SELECT" => crate::_internal::model::relation::Privilege::Select,
                "INSERT" => crate::_internal::model::relation::Privilege::Insert,
                "UPDATE" => crate::_internal::model::relation::Privilege::Update,
                "DELETE" => crate::_internal::model::relation::Privilege::Delete,
                "TRUNCATE" => crate::_internal::model::relation::Privilege::Truncate,
                "REFERENCES" => crate::_internal::model::relation::Privilege::References,
                "TRIGGER" => crate::_internal::model::relation::Privilege::Trigger,
                "MAINTAIN" => crate::_internal::model::relation::Privilege::Maintain,
                other => anyhow::bail!("unsupported relation privilege type '{other}'"),
            };
            Ok(RelationGrant {
                relation_id: ObjectId::new(
                    row.try_get::<_, String>("schema_name")
                        .context("privileged relation schema")?,
                    row.try_get::<_, String>("relation_name")
                        .context("privileged relation name")?,
                ),
                grantor: ObjectId::new(
                    "",
                    row.try_get::<_, String>("grantor")
                        .context("relation privilege grantor")?,
                ),
                grantee: ObjectId::new(
                    "",
                    row.try_get::<_, String>("grantee")
                        .context("relation privilege grantee")?,
                ),
                privilege,
                is_grantable: row
                    .try_get("is_grantable")
                    .context("relation privilege grant option")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((decorations, grants))
}

/// Load visible triggers, including their enabled mode and the parent trigger
/// identity PostgreSQL records for partitioned-table clones.
pub(super) fn load_triggers(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    schema_filter_with_fk: &str,
) -> Result<(
    Vec<crate::_internal::db::cache::TriggerCache>,
    std::collections::BTreeMap<ObjectId, u8>,
)> {
    let query = format!(
        "
        SELECT
            n.nspname AS table_schema,
            c.relname AS table_name,
            t.tgname AS trigger_name,
            t.tgenabled::text AS enabled_mode,
            (t.tgtype & 1) <> 0 AS row_level,
            (t.tgtype & 2) <> 0 AS is_before,
            (t.tgtype & 64) <> 0 AS is_instead,
            (t.tgtype & 4) <> 0 AS on_insert,
            (t.tgtype & 8) <> 0 AS on_delete,
            (t.tgtype & 16) <> 0 AS on_update,
            (t.tgtype & 32) <> 0 AS on_truncate,
            (t.tgoldtable IS NOT NULL OR t.tgnewtable IS NOT NULL) AS has_transition_tables,
            COALESCE(
                ARRAY(
                    SELECT a.attname::text
                    FROM unnest(t.tgattr) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_attribute a ON a.attrelid = t.tgrelid AND a.attnum = u.attnum
                    ORDER BY u.ord
                ),
                ARRAY[]::text[]
            ) AS update_of_columns,
            CASE WHEN t.tgqual IS NOT NULL THEN pg_get_triggerdef(t.oid) END AS trigger_def,
            pn.nspname AS parent_table_schema,
            pc.relname AS parent_table_name,
            pt.tgname AS parent_trigger_name,
            fn.nspname AS function_schema,
            f.proname || '()' AS function_name
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_proc f ON f.oid = t.tgfoid
        JOIN pg_namespace fn ON fn.oid = f.pronamespace
        LEFT JOIN pg_trigger pt ON pt.oid = t.tgparentid
        LEFT JOIN pg_class pc ON pc.oid = pt.tgrelid
        LEFT JOIN pg_namespace pn ON pn.oid = pc.relnamespace
        -- Parentage is catalog state, not an inference from inheritance and
        -- name: independently-created triggers can share both.
        WHERE (t.tgisinternal = false OR (t.tgparentid <> 0 AND pt.tgisinternal = false))
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
          AND n.nspname <> 'information_schema'
          {schema_filter_with_fk};
    "
    );
    let mut triggers = Vec::new();
    let mut timing_events = std::collections::BTreeMap::new();
    for row in client
        .query(&query, &[schema_values])
        .context("Failed to load triggers and trigger functions")?
    {
        let table_schema: String = row.try_get("table_schema").context("trigger schema")?;
        let table_name: String = row.try_get("table_name").context("trigger table name")?;
        let trigger_name: String = row.try_get("trigger_name").context("trigger name")?;
        let enabled_mode: String = row
            .try_get("enabled_mode")
            .context("trigger enabled mode")?;
        use crate::_internal::model::trigger::TriggerState;
        let mut mask = TriggerState::MASK_KNOWN;
        if row
            .try_get::<_, bool>("is_before")
            .context("trigger is_before")?
        {
            mask |= TriggerState::MASK_BEFORE;
        }
        if row
            .try_get::<_, bool>("is_instead")
            .context("trigger is_instead")?
        {
            mask |= TriggerState::MASK_INSTEAD_OF;
        }
        if row
            .try_get::<_, bool>("on_insert")
            .context("trigger on_insert")?
        {
            mask |= TriggerState::MASK_INSERT;
        }
        if row
            .try_get::<_, bool>("on_delete")
            .context("trigger on_delete")?
        {
            mask |= TriggerState::MASK_DELETE;
        }
        if row
            .try_get::<_, bool>("on_update")
            .context("trigger on_update")?
        {
            mask |= TriggerState::MASK_UPDATE;
        }
        if row
            .try_get::<_, bool>("on_truncate")
            .context("trigger on_truncate")?
        {
            mask |= TriggerState::MASK_TRUNCATE;
        }
        if row
            .try_get::<_, bool>("has_transition_tables")
            .context("trigger has_transition_tables")?
        {
            mask |= TriggerState::MASK_TRANSITION_TABLES;
        }
        let update_of_columns: Vec<String> = row
            .try_get("update_of_columns")
            .context("trigger update_of_columns")?;
        let when_columns = row
            .try_get::<_, Option<String>>("trigger_def")
            .context("trigger definition")?
            .map(|def| {
                let parsed = squawk_syntax::SourceFile::parse(&def);
                parsed
                    .tree()
                    .stmts()
                    .next()
                    .and_then(|stmt| crate::_internal::ast::visitor::AstVisitor::extract(&stmt))
                    .and_then(|fact| match fact {
                        crate::_internal::analysis::facts::StatementFact::CreateTrigger {
                            when_columns,
                            ..
                        } => Some(when_columns),
                        _ => None,
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        let table_id = ObjectId::new(&table_schema, &table_name);
        let composite_key = ObjectId::new(&table_schema, format!("{table_name}\0{trigger_name}"));
        timing_events.insert(composite_key, mask);
        triggers.push(crate::_internal::db::cache::TriggerCache {
            trigger_id: ObjectId::new(&table_schema, trigger_name),
            table_id,
            function_id: ObjectId::new(
                row.try_get::<_, String>("function_schema")
                    .context("trigger function schema")?,
                row.try_get::<_, String>("function_name")
                    .context("trigger function name")?,
            ),
            row_level: row.try_get("row_level").context("trigger level")?,
            parent_trigger_id: match (
                row.try_get::<_, Option<String>>("parent_table_schema")
                    .context("parent trigger table schema")?,
                row.try_get::<_, Option<String>>("parent_table_name")
                    .context("parent trigger table name")?,
                row.try_get::<_, Option<String>>("parent_trigger_name")
                    .context("parent trigger name")?,
            ) {
                (Some(schema), Some(table), Some(name)) => {
                    Some(ObjectId::new(schema, format!("{table}\0{name}")))
                }
                (None, None, None) => None,
                _ => anyhow::bail!("PostgreSQL returned incomplete parent trigger identity"),
            },
            enabled_mode: crate::_internal::model::trigger::TriggerEnableMode::from_pg_code(
                &enabled_mode,
            )
            .ok_or_else(|| anyhow::anyhow!("unknown pg_trigger.tgenabled value {enabled_mode}"))?,
            update_of_columns,
            when_columns,
        });
    }
    Ok((triggers, timing_events))
}

/// Loads inheritance and partition-parent edges, including detach-pending state.
pub(super) fn load_inheritances(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
) -> Result<Vec<InheritanceCache>> {
    let query = r#"
        SELECT
            child_ns.nspname AS child_schema,
            child.relname AS child_name,
            parent_ns.nspname AS parent_schema,
            parent.relname AS parent_name,
            inh.inhseqno,
            child.relispartition AS child_is_partition,
            inh.inhdetachpending
        FROM pg_inherits inh
        JOIN pg_class child ON child.oid = inh.inhrelid
        JOIN pg_namespace child_ns ON child_ns.oid = child.relnamespace
        JOIN pg_class parent ON parent.oid = inh.inhparent
        JOIN pg_namespace parent_ns ON parent_ns.oid = parent.relnamespace
        WHERE child.relkind IN ('r', 'p', 'f')
          AND parent.relkind IN ('r', 'p', 'f')
          AND child_ns.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND child_ns.nspname <> 'information_schema'
          AND parent_ns.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND parent_ns.nspname <> 'information_schema'
          AND (
              $1::text[] IS NULL
              OR child_ns.nspname = ANY($1)
              OR parent_ns.nspname = ANY($1)
          )
        ORDER BY child_ns.nspname, child.relname, inh.inhseqno
    "#;
    client
        .query(query, &[schema_values])
        .context("Failed to load table inheritance from pg_inherits")?
        .into_iter()
        .map(|row| {
            Ok(InheritanceCache {
                child: ObjectId::new(
                    row.try_get::<_, String>("child_schema")
                        .context("inheritance child schema")?,
                    row.try_get::<_, String>("child_name")
                        .context("inheritance child name")?,
                ),
                parent: ObjectId::new(
                    row.try_get::<_, String>("parent_schema")
                        .context("inheritance parent schema")?,
                    row.try_get::<_, String>("parent_name")
                        .context("inheritance parent name")?,
                ),
                sequence: row.try_get("inhseqno").context("inheritance sequence")?,
                is_partition: row
                    .try_get("child_is_partition")
                    .context("inheritance partition flag")?,
                detach_pending: row
                    .try_get("inhdetachpending")
                    .context("inheritance detach-pending flag")?,
            })
        })
        .collect()
}

/// Parse a PostgreSQL text-formatted array literal (`{1,2,3}`, `[0:2]={a,b}`, or `{"a,b","c\"d"}`) into element strings.
/// Parse a PostgreSQL text-formatted array literal using `pg_type.typdelim` (`;` for `box`, `,` for most types).
pub(crate) fn parse_pg_array_text_with_delim(raw: &str, delim: char) -> Vec<String> {
    let mut trimmed = raw.trim();
    if trimmed.starts_with('[')
        && let Some(eq_brace) = trimmed.find("]={")
    {
        trimmed = &trimmed[eq_brace + 2..];
    }
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Vec::new();
    };
    if inner.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut chars = inner.chars().peekable();
    let mut trailing_delim = false;
    while chars.peek().is_some() {
        trailing_delim = false;
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut item = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(escaped) = chars.next() {
                            item.push(escaped);
                        }
                    }
                    '"' => break,
                    other => item.push(other),
                }
            }
            out.push(item);
            if chars.peek() == Some(&delim) {
                chars.next();
                trailing_delim = true;
            }
        } else {
            let mut item = String::new();
            while let Some(&c) = chars.peek() {
                if c == delim {
                    chars.next();
                    trailing_delim = true;
                    break;
                }
                item.push(c);
                chars.next();
            }
            out.push(item);
        }
    }
    if trailing_delim {
        out.push(String::new());
    }
    out
}
