//! Catalog queries for `pg_depend`, `pg_rewrite`, `pg_trigger`, and `pg_inherits` to load view,
//! routine, trigger, statistics, and inheritance/partition dependencies.

use super::*;

/// Load view dependencies on routines and types across the scope boundary.
pub(super) fn load_view_object_dependencies(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<Vec<crate::_internal::db::cache::ViewObjectDependencyCache>> {
    let query = r#"
        SELECT vn.nspname AS obj_schema,
               vc.relname AS obj_name,
               'pg_proc'::text AS ref_kind,
               pn.nspname AS ref_schema,
               p.proname AS ref_name,
               ARRAY(
                   SELECT pg_catalog.format_type(t, NULL)
                   FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                   ORDER BY n
               )::text[] AS ref_args
        FROM pg_rewrite rw
        JOIN pg_class vc ON vc.oid = rw.ev_class
        JOIN pg_namespace vn ON vn.oid = vc.relnamespace
        JOIN pg_depend d ON d.objid = rw.oid
        JOIN pg_proc p ON p.oid = d.refobjid
        JOIN pg_namespace pn ON pn.oid = p.pronamespace
            WHERE vc.relkind IN ('v', 'm')
              AND d.classid = 'pg_rewrite'::regclass
              AND d.refclassid = 'pg_proc'::regclass
              AND d.deptype = 'n'
              AND vn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND vn.nspname <> 'information_schema'
              AND pn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND pn.nspname <> 'information_schema'
              AND (
              $1::text[] IS NULL
              OR vn.nspname = ANY($1)
              OR pn.nspname = ANY($1)
          )
        UNION ALL
        SELECT vn.nspname AS obj_schema,
               vc.relname AS obj_name,
               'pg_type'::text AS ref_kind,
               tn.nspname AS ref_schema,
               t.typname AS ref_name,
               NULL::text[] AS ref_args
        FROM pg_rewrite rw
        JOIN pg_class vc ON vc.oid = rw.ev_class
        JOIN pg_namespace vn ON vn.oid = vc.relnamespace
        JOIN pg_depend d ON d.objid = rw.oid
        JOIN pg_type t ON t.oid = d.refobjid
        JOIN pg_namespace tn ON tn.oid = t.typnamespace
            WHERE vc.relkind IN ('v', 'm')
              AND d.classid = 'pg_rewrite'::regclass
              AND d.refclassid = 'pg_type'::regclass
              AND d.deptype = 'n'
              AND vn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND vn.nspname <> 'information_schema'
              AND tn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND tn.nspname <> 'information_schema'
              AND (
              $1::text[] IS NULL
              OR vn.nspname = ANY($1)
              OR tn.nspname = ANY($1)
          )
    "#;

    let rows = client
        .query(query, &[schema_values])
        .context("Failed to load view object dependencies from pg_rewrite/pg_depend")?;

    let mut dependencies: Vec<crate::_internal::db::cache::ViewObjectDependencyCache> = Vec::new();
    let mut seen = HashSet::with_capacity(rows.len());
    for row in rows {
        let dependent = ObjectId::new(
            row.try_get::<_, String>("obj_schema")
                .context("view schema")?,
            row.try_get::<_, String>("obj_name").context("view name")?,
        );
        let schema = row
            .try_get::<_, String>("ref_schema")
            .context("referenced schema")?;
        let name = row
            .try_get::<_, String>("ref_name")
            .context("referenced name")?;
        let kind: String = row.try_get("ref_kind").context("referenced kind")?;
        let raw_args: Vec<String> = row
            .try_get::<_, Option<Vec<String>>>("ref_args")
            .context("referenced argument types")?
            .unwrap_or_default();
        let target = match kind.as_str() {
            "pg_proc" => {
                let signature = raw_args
                    .iter()
                    .map(|argument| {
                        crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                            argument,
                            builtin_types,
                        )
                        .render()
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                ViewDependencyTarget::Routine {
                    routine: ObjectId::new(schema, format!("{name}({signature})")),
                }
            }
            _ => ViewDependencyTarget::Type {
                ty: ObjectId::new(schema, name),
            },
        };
        let dependency =
            crate::_internal::db::cache::ViewObjectDependencyCache { dependent, target };
        if seen.insert(dependency.clone()) {
            dependencies.push(dependency);
        }
    }
    Ok(dependencies)
}

/// Queries `pg_rewrite` and `pg_depend` to load relation and column dependencies of views and materialized views.
pub(super) fn load_view_dependencies(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
) -> Result<Vec<ViewDependencyCache>> {
    let query = r#"
        SELECT DISTINCT
            vn.nspname AS obj_schema,
            vc.relname AS obj_name,
            tn.nspname AS ref_schema,
            tc.relname AS ref_name,
            a.attname AS ref_column
        FROM pg_rewrite rw
        JOIN pg_class vc ON vc.oid = rw.ev_class
        JOIN pg_namespace vn ON vn.oid = vc.relnamespace
        JOIN pg_depend d ON d.objid = rw.oid
        JOIN pg_class tc ON tc.oid = d.refobjid
        JOIN pg_namespace tn ON tn.oid = tc.relnamespace
        LEFT JOIN pg_attribute a
          ON a.attrelid = tc.oid
         AND a.attnum = d.refobjsubid
         AND d.refobjsubid > 0
         AND NOT a.attisdropped
            WHERE vc.relkind IN ('v', 'm')
              AND d.classid = 'pg_rewrite'::regclass
              AND d.refclassid = 'pg_class'::regclass
              AND d.deptype = 'n'
              AND tc.oid <> vc.oid
              AND tc.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND vn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND vn.nspname <> 'information_schema'
              AND tn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND tn.nspname <> 'information_schema'
              AND (
              $1::text[] IS NULL
              OR vn.nspname = ANY($1)
              OR tn.nspname = ANY($1)
          )
    "#;

    let rows = client
        .query(query, &[schema_values])
        .context("Failed to load view dependencies from pg_rewrite/pg_depend")?;
    rows.into_iter()
        .map(|row| {
            Ok(ViewDependencyCache {
                dependent: ObjectId::new(
                    row.try_get::<_, String>("obj_schema")
                        .context("view dependency schema")?,
                    row.try_get::<_, String>("obj_name")
                        .context("view dependency name")?,
                ),
                referenced: ObjectId::new(
                    row.try_get::<_, String>("ref_schema")
                        .context("view dependency referenced schema")?,
                    row.try_get::<_, String>("ref_name")
                        .context("view dependency referenced name")?,
                ),
                referenced_column: row
                    .try_get("ref_column")
                    .context("view dependency referenced column")?,
            })
        })
        .collect()
}

/// Every dependency crossing an explicit schema scope, with both endpoints.
///
/// One query resolves both sides of each `pg_depend` row: the in-scope object
/// being depended on, and the out-of-scope object that depends on it. Class to
/// catalog resolution lives in one lateral per side, so a dependent class
/// cannot be handled inconsistently between families.
pub(super) fn load_scoped_external_dependencies(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<ScopedExternalDependencies> {
    let Some(schemas) = schema_values else {
        return Ok(ScopedExternalDependencies {
            edges: Vec::new(),
            external_schemas: Vec::new(),
        });
    };
    if schemas.is_empty() {
        return Ok(ScopedExternalDependencies {
            edges: Vec::new(),
            external_schemas: Vec::new(),
        });
    }
    let query = r#"
        WITH in_scope AS (
            SELECT 'r' AS family, c.relkind::text AS relkind,
                   n.nspname AS schema, c.relname AS name, NULL::text[] AS args,
                   'pg_class'::regclass AS refclassid, c.oid AS refobjid
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY($1)
            UNION ALL
            SELECT 't', NULL, n.nspname, t.typname, NULL::text[],
                   'pg_type'::regclass, t.oid
            FROM pg_type t
            JOIN pg_namespace n ON n.oid = t.typnamespace
            WHERE n.nspname = ANY($1)
            UNION ALL
            SELECT 'p', NULL, n.nspname, p.proname,
                   ARRAY(
                       SELECT pg_catalog.format_type(t, NULL)
                       FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                       ORDER BY n
                   )::text[],
                   'pg_proc'::regclass, p.oid
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = ANY($1)
            UNION ALL
            SELECT 'o', NULL, n.nspname, o.oprname, NULL::text[],
                   'pg_operator'::regclass, o.oid
            FROM pg_operator o
            JOIN pg_namespace n ON n.oid = o.oprnamespace
            WHERE n.nspname = ANY($1)
        )
        SELECT DISTINCT
            ref.family AS ref_family,
            ref.relkind AS ref_relkind,
            ref.schema AS ref_schema,
            ref.name AS ref_name,
            ref.args AS ref_args,
            dep_side.schema AS dep_schema,
            dep_side.name AS dep_name
        FROM pg_depend d
        JOIN in_scope ref
          ON ref.refclassid = d.refclassid
         AND ref.refobjid = d.refobjid
        LEFT JOIN LATERAL (
            SELECT n.nspname AS schema, c.relname AS name
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.oid = COALESCE(
                CASE d.classid WHEN 'pg_class'::regclass THEN d.objid END,
                CASE d.classid
                    WHEN 'pg_constraint'::regclass
                        THEN (SELECT conrelid FROM pg_constraint WHERE oid = d.objid)
                    WHEN 'pg_rewrite'::regclass
                        THEN (SELECT ev_class FROM pg_rewrite WHERE oid = d.objid)
                    WHEN 'pg_attrdef'::regclass
                        THEN (SELECT adrelid FROM pg_attrdef WHERE oid = d.objid)
                    WHEN 'pg_trigger'::regclass
                        THEN (SELECT tgrelid FROM pg_trigger WHERE oid = d.objid)
                    WHEN 'pg_policy'::regclass
                        THEN (SELECT polrelid FROM pg_policy WHERE oid = d.objid)
                END
            )
            UNION ALL
            SELECT n.nspname, p.proname
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE d.classid = 'pg_proc'::regclass AND p.oid = d.objid
            UNION ALL
            SELECT n.nspname, t.typname
            FROM pg_type t
            JOIN pg_namespace n ON n.oid = t.typnamespace
            WHERE t.oid = COALESCE(
                CASE d.classid WHEN 'pg_type'::regclass THEN d.objid END,
                CASE d.classid
                    WHEN 'pg_constraint'::regclass
                        THEN (SELECT NULLIF(contypid, 0::oid) FROM pg_constraint WHERE oid = d.objid)
                END
            )
            UNION ALL
            SELECT n.nspname, s.stxname
            FROM pg_statistic_ext s
            JOIN pg_namespace n ON n.oid = s.stxnamespace
            WHERE d.classid = 'pg_statistic_ext'::regclass AND s.oid = d.objid
            UNION ALL
            SELECT n.nspname, o.oprname
            FROM pg_operator o
            JOIN pg_namespace n ON n.oid = o.oprnamespace
            WHERE d.classid = 'pg_operator'::regclass AND o.oid = d.objid
            UNION ALL
            SELECT n.nspname, oc.opcname
            FROM pg_opclass oc
            JOIN pg_namespace n ON n.oid = oc.opcnamespace
            WHERE d.classid = 'pg_opclass'::regclass AND oc.oid = d.objid
            UNION ALL
            SELECT n.nspname, ofam.opfname
            FROM pg_opfamily ofam
            JOIN pg_namespace n ON n.oid = ofam.opfnamespace
            WHERE d.classid = 'pg_opfamily'::regclass AND ofam.oid = d.objid
            UNION ALL
            SELECT n.nspname, conv.conname
            FROM pg_conversion conv
            JOIN pg_namespace n ON n.oid = conv.connamespace
            WHERE d.classid = 'pg_conversion'::regclass AND conv.oid = d.objid
            UNION ALL
            SELECT
                CASE
                    WHEN NOT (sn.nspname = ANY($1))
                         AND sn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
                         AND sn.nspname <> 'information_schema'
                    THEN sn.nspname
                    ELSE tn.nspname
                END,
                st.typname || '->' || tt.typname
            FROM pg_cast ca
            JOIN pg_type st ON st.oid = ca.castsource
            JOIN pg_namespace sn ON sn.oid = st.typnamespace
            JOIN pg_type tt ON tt.oid = ca.casttarget
            JOIN pg_namespace tn ON tn.oid = tt.typnamespace
            WHERE d.classid = 'pg_cast'::regclass AND ca.oid = d.objid
            UNION ALL
            SELECT n.nspname, cfg.cfgname
            FROM pg_ts_config cfg
            JOIN pg_namespace n ON n.oid = cfg.cfgnamespace
            WHERE d.classid = 'pg_ts_config'::regclass AND cfg.oid = d.objid
            UNION ALL
            SELECT n.nspname, dict.dictname
            FROM pg_ts_dict dict
            JOIN pg_namespace n ON n.oid = dict.dictnamespace
            WHERE d.classid = 'pg_ts_dict'::regclass AND dict.oid = d.objid
            UNION ALL
            SELECT n.nspname, prs.prsname
            FROM pg_ts_parser prs
            JOIN pg_namespace n ON n.oid = prs.prsnamespace
            WHERE d.classid = 'pg_ts_parser'::regclass AND prs.oid = d.objid
            UNION ALL
            SELECT n.nspname, tmpl.tmplname
            FROM pg_ts_template tmpl
            JOIN pg_namespace n ON n.oid = tmpl.tmplnamespace
            WHERE d.classid = 'pg_ts_template'::regclass AND tmpl.oid = d.objid
        ) dep_side ON TRUE
        WHERE (
            dep_side.schema IS NULL
            OR NOT (dep_side.schema = ANY($1))
          )
          AND (
            dep_side.schema IS NULL
            OR (
              dep_side.schema NOT LIKE 'pg\_%' ESCAPE '\'
              AND dep_side.schema <> 'information_schema'
            )
          )
          AND (
            d.deptype NOT IN ('i', 'a', 'P', 'S')
            OR dep_side.schema IS NOT NULL
          )
    "#;
    let mut edges = Vec::new();
    let mut external_schemas: std::collections::BTreeSet<String> = Default::default();
    for row in client
        .query(query, &[schemas])
        .context("Failed to load scoped external dependency boundaries")?
    {
        let relkind: Option<String> = row.try_get("ref_relkind")?;
        let family = match (
            row.try_get::<_, String>("ref_family")?.as_str(),
            relkind.as_deref(),
        ) {
            ("r", Some("i" | "I")) => CatalogFamily::Indexes,
            ("r", _) => CatalogFamily::Relations,
            ("t", _) => CatalogFamily::Types,
            ("p", _) => CatalogFamily::Routines,
            // An operator is a real cross-scope reference, but nothing in the
            // model is an operator, so it has no family to belong to. It still
            // names a schema the consumer should know about.
            ("o", _) => {
                if let Some(schema) = row.try_get::<_, Option<String>>("dep_schema")? {
                    external_schemas.insert(schema);
                }
                continue;
            }
            (other, _) => return Err(anyhow::anyhow!("unknown dependency family {other}")),
        };
        let scoped = ObjectId::new(
            row.try_get::<_, String>("ref_schema")?,
            if family == CatalogFamily::Routines {
                let name: String = row.try_get("ref_name")?;
                let raw_args: Vec<String> = row
                    .try_get::<_, Option<Vec<String>>>("ref_args")?
                    .unwrap_or_default();
                let signature = raw_args
                    .iter()
                    .map(|argument| {
                        crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                            argument,
                            builtin_types,
                        )
                        .render()
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{name}({signature})")
            } else {
                row.try_get::<_, String>("ref_name")?
            },
        );
        let external_schema: Option<String> = row.try_get("dep_schema")?;
        edges.push(match external_schema {
            Some(schema) => ScopedDependencyEdge::new(
                family,
                scoped,
                ObjectId::new(schema, row.try_get::<_, String>("dep_name")?),
            ),
            None => ScopedDependencyEdge::unresolved_external(family, scoped),
        });
    }
    Ok(ScopedExternalDependencies {
        edges,
        external_schemas: external_schemas.into_iter().collect(),
    })
}

/// What the scope-boundary query observed: family-attributed edges plus the
/// schemas that reference the scope through a class the model does not hold.
pub(super) struct ScopedExternalDependencies {
    pub(super) edges: Vec<ScopedDependencyEdge>,
    pub(super) external_schemas: Vec<String>,
}

/// Queries `pg_depend` and `pg_proc` to load dependencies of functions, procedures, and aggregates
/// on tables, columns, other routines, and user-defined types.
pub(super) fn load_routine_dependencies(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<Vec<crate::_internal::db::cache::RoutineDependencyCache>> {
    let query = r#"
        SELECT pn.nspname AS obj_schema,
               p.proname AS obj_name,
               ARRAY(
                   SELECT pg_catalog.format_type(t, NULL)
                   FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                   ORDER BY n
               )::text[] AS obj_args,
               'pg_class'::text AS ref_kind,
               rn.nspname AS ref_schema,
               rc.relname AS ref_name,
               a.attname AS ref_column,
               NULL::text[] AS ref_args
        FROM pg_depend d
        JOIN pg_proc p ON p.oid = d.objid
        JOIN pg_namespace pn ON pn.oid = p.pronamespace
        JOIN pg_class rc ON rc.oid = d.refobjid
        JOIN pg_namespace rn ON rn.oid = rc.relnamespace
        LEFT JOIN pg_attribute a
          ON a.attrelid = rc.oid
         AND a.attnum = d.refobjsubid
         AND d.refobjsubid > 0
         AND NOT a.attisdropped
        WHERE d.classid = 'pg_proc'::regclass
          AND d.refclassid = 'pg_class'::regclass
          AND d.deptype = 'n'
          AND rc.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
          AND pn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND pn.nspname <> 'information_schema'
          AND rn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND rn.nspname <> 'information_schema'
          AND ($1::text[] IS NULL OR pn.nspname = ANY($1) OR rn.nspname = ANY($1))
        UNION ALL
        SELECT pn.nspname AS obj_schema,
               p.proname AS obj_name,
               ARRAY(
                   SELECT pg_catalog.format_type(t, NULL)
                   FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                   ORDER BY n
               )::text[] AS obj_args,
               'pg_proc'::text AS ref_kind,
               rpn.nspname AS ref_schema,
               rp.proname AS ref_name,
               NULL::text AS ref_column,
               ARRAY(
                   SELECT pg_catalog.format_type(t, NULL)
                   FROM unnest(rp.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                   ORDER BY n
               )::text[] AS ref_args
        FROM pg_depend d
        JOIN pg_proc p ON p.oid = d.objid
        JOIN pg_namespace pn ON pn.oid = p.pronamespace
        JOIN pg_proc rp ON rp.oid = d.refobjid
        JOIN pg_namespace rpn ON rpn.oid = rp.pronamespace
        WHERE d.classid = 'pg_proc'::regclass
          AND d.refclassid = 'pg_proc'::regclass
          AND d.deptype = 'n'
          AND p.oid <> rp.oid
          AND pn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND pn.nspname <> 'information_schema'
          AND rpn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND rpn.nspname <> 'information_schema'
          AND ($1::text[] IS NULL OR pn.nspname = ANY($1) OR rpn.nspname = ANY($1))
        UNION ALL
        SELECT pn.nspname AS obj_schema,
               p.proname AS obj_name,
               ARRAY(
                   SELECT pg_catalog.format_type(t, NULL)
                   FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                   ORDER BY n
               )::text[] AS obj_args,
               CASE WHEN tc.oid IS NOT NULL THEN 'pg_class'::text ELSE 'pg_type'::text END AS ref_kind,
               tn.nspname AS ref_schema,
               COALESCE(tc.relname, et.typname, t.typname) AS ref_name,
               NULL::text AS ref_column,
               NULL::text[] AS ref_args
        FROM pg_depend d
        JOIN pg_proc p ON p.oid = d.objid
        JOIN pg_namespace pn ON pn.oid = p.pronamespace
        JOIN pg_type t ON t.oid = d.refobjid
        JOIN pg_namespace tn ON tn.oid = t.typnamespace
        LEFT JOIN pg_type et ON t.typelem <> 0 AND t.typlen = -1 AND et.oid = t.typelem
        LEFT JOIN pg_class tc
          ON tc.oid = COALESCE(NULLIF(t.typrelid, 0), NULLIF(et.typrelid, 0))
         AND tc.relkind IN ('r', 'p', 'v', 'm', 'f')
        WHERE d.classid = 'pg_proc'::regclass
          AND d.refclassid = 'pg_type'::regclass
          AND d.deptype = 'n'
          AND pn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND pn.nspname <> 'information_schema'
          AND tn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND tn.nspname <> 'information_schema'
          AND ($1::text[] IS NULL OR pn.nspname = ANY($1) OR tn.nspname = ANY($1))
    "#;
    let rows = client
        .query(query, &[schema_values])
        .context("Failed to load routine dependencies from pg_proc/pg_depend")?;
    let mut dependencies = Vec::new();
    let mut seen = HashSet::with_capacity(rows.len());
    for row in rows {
        let obj_schema: String = row.try_get("obj_schema").context("routine schema")?;
        let obj_name: String = row.try_get("obj_name").context("routine name")?;
        let obj_args: Vec<String> = row
            .try_get::<_, Option<Vec<String>>>("obj_args")
            .context("routine args")?
            .unwrap_or_default();
        let obj_sig = obj_args
            .iter()
            .map(|arg| {
                crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                    arg,
                    builtin_types,
                )
                .render()
            })
            .collect::<Vec<_>>()
            .join(",");
        let dependent = ObjectId::new(obj_schema, format!("{obj_name}({obj_sig})"));
        let ref_kind: String = row.try_get("ref_kind").context("ref kind")?;
        let ref_schema: String = row.try_get("ref_schema").context("ref schema")?;
        let ref_name: String = row.try_get("ref_name").context("ref name")?;
        let target = match ref_kind.as_str() {
            "pg_class" => crate::_internal::db::cache::RoutineDependencyTarget::Relation {
                relation: ObjectId::new(ref_schema, ref_name),
                column: row.try_get("ref_column").context("ref column")?,
            },
            "pg_proc" => {
                let ref_args: Vec<String> = row
                    .try_get::<_, Option<Vec<String>>>("ref_args")
                    .context("ref args")?
                    .unwrap_or_default();
                let ref_sig = ref_args
                    .iter()
                    .map(|arg| {
                        crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                            arg,
                            builtin_types,
                        )
                        .render()
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                crate::_internal::db::cache::RoutineDependencyTarget::Routine {
                    routine: ObjectId::new(ref_schema, format!("{ref_name}({ref_sig})")),
                }
            }
            _ => crate::_internal::db::cache::RoutineDependencyTarget::Type {
                ty: ObjectId::new(ref_schema, ref_name),
            },
        };
        let entry = crate::_internal::db::cache::RoutineDependencyCache { dependent, target };
        if seen.insert(entry.clone()) {
            dependencies.push(entry);
        }
    }
    Ok(dependencies)
}

/// Queries `pg_depend` and `pg_statistic_ext` to load routines referenced by extended statistics expressions.
pub(super) fn load_statistics_routine_dependencies(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<std::collections::BTreeMap<ObjectId, Vec<ObjectId>>> {
    let query = r#"
        SELECT sn.nspname AS stats_schema,
               s.stxname AS stats_name,
               pn.nspname AS func_schema,
               p.proname AS func_name,
               ARRAY(
                   SELECT pg_catalog.format_type(t, NULL)
                   FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                   ORDER BY n
               )::text[] AS func_args
        FROM pg_depend d
        JOIN pg_statistic_ext s ON s.oid = d.objid
        JOIN pg_namespace sn ON sn.oid = s.stxnamespace
        JOIN pg_proc p ON p.oid = d.refobjid
        JOIN pg_namespace pn ON pn.oid = p.pronamespace
        WHERE d.classid = 'pg_statistic_ext'::regclass
          AND d.refclassid = 'pg_proc'::regclass
          AND d.deptype = 'n'
          AND sn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND sn.nspname <> 'information_schema'
          AND pn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND pn.nspname <> 'information_schema'
          AND ($1::text[] IS NULL OR sn.nspname = ANY($1) OR pn.nspname = ANY($1))
        ORDER BY sn.nspname, s.stxname, pn.nspname, p.proname
    "#;
    let rows = client
        .query(query, &[schema_values])
        .context("Failed to load extended statistics routine dependencies")?;
    let mut map: std::collections::BTreeMap<ObjectId, Vec<ObjectId>> =
        std::collections::BTreeMap::new();
    for row in rows {
        let stats_id = ObjectId::new(
            row.try_get::<_, String>("stats_schema")
                .context("statistics schema")?,
            row.try_get::<_, String>("stats_name")
                .context("statistics name")?,
        );
        let func_schema: String = row.try_get("func_schema").context("function schema")?;
        let func_name: String = row.try_get("func_name").context("function name")?;
        let func_args: Vec<String> = row
            .try_get::<_, Option<Vec<String>>>("func_args")
            .context("function args")?
            .unwrap_or_default();
        let sig = func_args
            .iter()
            .map(|arg| {
                crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                    arg,
                    builtin_types,
                )
                .render()
            })
            .collect::<Vec<_>>()
            .join(",");
        let routine_id = ObjectId::new(func_schema, format!("{func_name}({sig})"));
        let entry = map.entry(stats_id).or_default();
        if !entry.contains(&routine_id) {
            entry.push(routine_id);
        }
    }
    Ok(map)
}
