//! PostgreSQL 14–19 catalog loaders for extensibility objects:
//! `pg_language`, `pg_transform`, `pg_operator`, `pg_opfamily`, `pg_conversion`,
//! `pg_ts_config`, `pg_ts_dict`, `pg_ts_parser`, `pg_ts_template`, and view-to-operator `pg_depend` edges.

use anyhow::{Context, Result};
use postgres::GenericClient;
use std::collections::BTreeMap;

use crate::_internal::analysis::resolver::Resolver;
use crate::_internal::ast::identifiers::ObjectId;
use crate::_internal::db::cache::{
    ConversionCache, LanguageCache, OperatorCache, OperatorKey, OpfamilyCache, TransformCache,
    TsConfigCache, TsDictCache, TsParserCache, TsTemplateCache,
};
use crate::_internal::model::builtin_type::BuiltinTypeCatalogue;

/// Canonicalize a `pg_proc` reference to match `load_routines` (`name(type1,type2)`).
pub(super) fn canonical_routine_id(
    schema: Option<String>,
    name: Option<String>,
    arg_types: Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Option<ObjectId> {
    let (Some(schema), Some(name)) = (schema, name) else {
        return None;
    };
    let normalized_args = arg_types
        .unwrap_or_default()
        .into_iter()
        .map(|arg| Resolver::normalize_function_arg_type(&arg, builtin_types).render())
        .collect::<Vec<_>>()
        .join(",");
    Some(ObjectId::new(schema, format!("{name}({normalized_args})")))
}

pub(super) fn load_languages(
    client: &mut impl GenericClient,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<BTreeMap<String, LanguageCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                l.lanname,
                r.rolname AS owner_name,
                l.lanpltrusted AS trusted,
                hn.nspname AS handler_schema,
                hp.proname AS handler_name,
                CASE WHEN hp.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(hp.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS handler_args,
                in_ns.nspname AS inline_schema,
                ip.proname AS inline_name,
                CASE WHEN ip.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(ip.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS inline_args,
                vn.nspname AS validator_schema,
                vp.proname AS validator_name,
                CASE WHEN vp.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(vp.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS validator_args
            FROM pg_catalog.pg_language l
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = l.lanowner
            LEFT JOIN pg_catalog.pg_proc hp ON hp.oid = l.lanplcallfoid AND l.lanplcallfoid <> 0
            LEFT JOIN pg_catalog.pg_namespace hn ON hn.oid = hp.pronamespace
            LEFT JOIN pg_catalog.pg_proc ip ON ip.oid = l.laninline AND l.laninline <> 0
            LEFT JOIN pg_catalog.pg_namespace in_ns ON in_ns.oid = ip.pronamespace
            LEFT JOIN pg_catalog.pg_proc vp ON vp.oid = l.lanvalidator AND l.lanvalidator <> 0
            LEFT JOIN pg_catalog.pg_namespace vn ON vn.oid = vp.pronamespace
            ORDER BY l.lanname
            "#,
            &[],
        )
        .context("Failed to query pg_catalog.pg_language")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let name: String = row.try_get("lanname")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        let trusted: bool = row.try_get("trusted")?;
        let handler_schema: Option<String> = row.try_get("handler_schema")?;
        let handler_name: Option<String> = row.try_get("handler_name")?;
        let handler_args: Option<Vec<String>> = row.try_get("handler_args")?;
        let inline_schema: Option<String> = row.try_get("inline_schema")?;
        let inline_name: Option<String> = row.try_get("inline_name")?;
        let inline_args: Option<Vec<String>> = row.try_get("inline_args")?;
        let validator_schema: Option<String> = row.try_get("validator_schema")?;
        let validator_name: Option<String> = row.try_get("validator_name")?;
        let validator_args: Option<Vec<String>> = row.try_get("validator_args")?;
        let handler =
            canonical_routine_id(handler_schema, handler_name, handler_args, builtin_types);
        let inline_handler =
            canonical_routine_id(inline_schema, inline_name, inline_args, builtin_types);
        let validator = canonical_routine_id(
            validator_schema,
            validator_name,
            validator_args,
            builtin_types,
        );
        out.insert(
            name.clone(),
            LanguageCache {
                name,
                owner,
                trusted,
                handler,
                inline_handler,
                validator,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_transforms(
    client: &mut impl GenericClient,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<BTreeMap<(ObjectId, String), TransformCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                tn.nspname AS type_schema,
                t.typname AS type_name,
                l.lanname AS language_name,
                fn_ns.nspname AS from_schema,
                fp.proname AS from_name,
                CASE WHEN fp.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(fp.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS from_args,
                tn_ns.nspname AS to_schema,
                tp.proname AS to_name,
                CASE WHEN tp.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(tp.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS to_args
            FROM pg_catalog.pg_transform tr
            JOIN pg_catalog.pg_type t ON t.oid = tr.trftype
            JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
            JOIN pg_catalog.pg_language l ON l.oid = tr.trflang
            LEFT JOIN pg_catalog.pg_proc fp ON fp.oid = tr.trffromsql AND tr.trffromsql <> 0
            LEFT JOIN pg_catalog.pg_namespace fn_ns ON fn_ns.oid = fp.pronamespace
            LEFT JOIN pg_catalog.pg_proc tp ON tp.oid = tr.trftosql AND tr.trftosql <> 0
            LEFT JOIN pg_catalog.pg_namespace tn_ns ON tn_ns.oid = tp.pronamespace
            ORDER BY tn.nspname, t.typname, l.lanname
            "#,
            &[],
        )
        .context("Failed to query pg_catalog.pg_transform")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let type_schema: String = row.try_get("type_schema")?;
        let type_name: String = row.try_get("type_name")?;
        let language: String = row.try_get("language_name")?;
        let from_schema: Option<String> = row.try_get("from_schema")?;
        let from_name: Option<String> = row.try_get("from_name")?;
        let from_args: Option<Vec<String>> = row.try_get("from_args")?;
        let to_schema: Option<String> = row.try_get("to_schema")?;
        let to_name: Option<String> = row.try_get("to_name")?;
        let to_args: Option<Vec<String>> = row.try_get("to_args")?;
        let type_id = ObjectId::new(type_schema, type_name);
        let from_sql = canonical_routine_id(from_schema, from_name, from_args, builtin_types);
        let to_sql = canonical_routine_id(to_schema, to_name, to_args, builtin_types);
        out.insert(
            (type_id.clone(), language.clone()),
            TransformCache {
                type_id,
                language,
                from_sql,
                to_sql,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_operators(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<BTreeMap<OperatorKey, OperatorCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                o.oprname AS op_name,
                CASE WHEN o.oprleft = 0 THEN NULL ELSE pg_catalog.format_type(o.oprleft, NULL) END AS left_type,
                CASE WHEN o.oprright = 0 THEN NULL ELSE pg_catalog.format_type(o.oprright, NULL) END AS right_type,
                r.rolname AS owner_name,
                pn.nspname AS proc_schema,
                p.proname AS proc_name,
                CASE WHEN p.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS proc_args
            FROM pg_catalog.pg_operator o
            JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = o.oprowner
            LEFT JOIN pg_catalog.pg_proc p ON p.oid = o.oprcode AND o.oprcode <> 0
            LEFT JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
            WHERE n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND n.nspname <> 'information_schema'
              AND ($1::text[] IS NULL OR n.nspname = ANY($1))
            ORDER BY n.nspname, o.oprname, 3, 4
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_operator")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("op_name")?;
        let left_type: Option<String> = row.try_get("left_type")?;
        let right_type: Option<String> = row.try_get("right_type")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        let proc_schema: Option<String> = row.try_get("proc_schema")?;
        let proc_name: Option<String> = row.try_get("proc_name")?;
        let proc_args: Option<Vec<String>> = row.try_get("proc_args")?;
        let procedure = canonical_routine_id(proc_schema, proc_name, proc_args, builtin_types);
        let key = (
            schema.clone(),
            name.clone(),
            left_type.clone(),
            right_type.clone(),
        );
        out.insert(
            key,
            OperatorCache {
                schema,
                name,
                left_type,
                right_type,
                owner,
                procedure,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_opfamilies(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<BTreeMap<(String, String, String), OpfamilyCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                f.opfname AS family_name,
                am.amname AS method_name,
                r.rolname AS owner_name
            FROM pg_catalog.pg_opfamily f
            JOIN pg_catalog.pg_namespace n ON n.oid = f.opfnamespace
            JOIN pg_catalog.pg_am am ON am.oid = f.opfmethod
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = f.opfowner
            WHERE n.nspname = 'pg_catalog'
               OR ($1::text[] IS NULL AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\' AND n.nspname <> 'information_schema')
               OR ($1::text[] IS NOT NULL AND n.nspname = ANY($1))
            ORDER BY n.nspname, f.opfname, am.amname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_opfamily")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("family_name")?;
        let method: String = row.try_get("method_name")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        out.insert(
            (schema.clone(), name.clone(), method.clone()),
            OpfamilyCache {
                schema,
                name,
                method,
                owner,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_conversions(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<BTreeMap<ObjectId, ConversionCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                c.conname AS conversion_name,
                pg_catalog.pg_encoding_to_char(c.conforencoding) AS source_encoding,
                pg_catalog.pg_encoding_to_char(c.contoencoding) AS dest_encoding,
                c.condefault AS is_default,
                r.rolname AS owner_name,
                pn.nspname AS proc_schema,
                p.proname AS proc_name,
                CASE WHEN p.oid IS NOT NULL THEN ARRAY(
                    SELECT pg_catalog.format_type(t, NULL)
                    FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY AS u(t, n)
                    ORDER BY n
                )::text[] END AS proc_args
            FROM pg_catalog.pg_conversion c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.connamespace
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = c.conowner
            LEFT JOIN pg_catalog.pg_proc p ON p.oid = c.conproc AND c.conproc <> 0
            LEFT JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
            WHERE n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND n.nspname <> 'information_schema'
              AND ($1::text[] IS NULL OR n.nspname = ANY($1))
            ORDER BY n.nspname, c.conname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_conversion")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("conversion_name")?;
        let source_encoding: String = row.try_get("source_encoding")?;
        let dest_encoding: String = row.try_get("dest_encoding")?;
        let is_default: bool = row.try_get("is_default")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        let proc_schema: Option<String> = row.try_get("proc_schema")?;
        let proc_name: Option<String> = row.try_get("proc_name")?;
        let proc_args: Option<Vec<String>> = row.try_get("proc_args")?;
        let function = canonical_routine_id(proc_schema, proc_name, proc_args, builtin_types);
        let id = ObjectId::new(schema.clone(), name.clone());
        out.insert(
            id,
            ConversionCache {
                schema,
                name,
                source_encoding,
                dest_encoding,
                function,
                is_default,
                owner,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_ts_parsers(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<BTreeMap<ObjectId, TsParserCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                p.prsname AS parser_name
            FROM pg_catalog.pg_ts_parser p
            JOIN pg_catalog.pg_namespace n ON n.oid = p.prsnamespace
            WHERE n.nspname = 'pg_catalog'
               OR ($1::text[] IS NULL AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\' AND n.nspname <> 'information_schema')
               OR ($1::text[] IS NOT NULL AND n.nspname = ANY($1))
            ORDER BY n.nspname, p.prsname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_ts_parser")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("parser_name")?;
        let id = ObjectId::new(schema.clone(), name.clone());
        out.insert(id, TsParserCache { schema, name });
    }
    Ok(out)
}

pub(super) fn load_ts_templates(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<BTreeMap<ObjectId, TsTemplateCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                t.tmplname AS template_name
            FROM pg_catalog.pg_ts_template t
            JOIN pg_catalog.pg_namespace n ON n.oid = t.tmplnamespace
            WHERE n.nspname = 'pg_catalog'
               OR ($1::text[] IS NULL AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\' AND n.nspname <> 'information_schema')
               OR ($1::text[] IS NOT NULL AND n.nspname = ANY($1))
            ORDER BY n.nspname, t.tmplname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_ts_template")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("template_name")?;
        let id = ObjectId::new(schema.clone(), name.clone());
        out.insert(id, TsTemplateCache { schema, name });
    }
    Ok(out)
}

pub(super) fn load_ts_dicts(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<BTreeMap<ObjectId, TsDictCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                d.dictname AS dict_name,
                tn.nspname AS tmpl_schema,
                t.tmplname AS tmpl_name,
                r.rolname AS owner_name
            FROM pg_catalog.pg_ts_dict d
            JOIN pg_catalog.pg_namespace n ON n.oid = d.dictnamespace
            JOIN pg_catalog.pg_ts_template t ON t.oid = d.dicttemplate
            JOIN pg_catalog.pg_namespace tn ON tn.oid = t.tmplnamespace
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = d.dictowner
            WHERE n.nspname = 'pg_catalog'
               OR ($1::text[] IS NULL AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\' AND n.nspname <> 'information_schema')
               OR ($1::text[] IS NOT NULL AND n.nspname = ANY($1))
            ORDER BY n.nspname, d.dictname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_ts_dict")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("dict_name")?;
        let tmpl_schema: String = row.try_get("tmpl_schema")?;
        let tmpl_name: String = row.try_get("tmpl_name")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        let id = ObjectId::new(schema.clone(), name.clone());
        out.insert(
            id,
            TsDictCache {
                schema,
                name,
                template: ObjectId::new(tmpl_schema, tmpl_name),
                owner,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_ts_configs(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<BTreeMap<ObjectId, TsConfigCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                c.cfgname AS config_name,
                pn.nspname AS parser_schema,
                p.prsname AS parser_name,
                r.rolname AS owner_name
            FROM pg_catalog.pg_ts_config c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.cfgnamespace
            JOIN pg_catalog.pg_ts_parser p ON p.oid = c.cfgparser
            JOIN pg_catalog.pg_namespace pn ON pn.oid = p.prsnamespace
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = c.cfgowner
            WHERE n.nspname = 'pg_catalog'
               OR ($1::text[] IS NULL AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\' AND n.nspname <> 'information_schema')
               OR ($1::text[] IS NOT NULL AND n.nspname = ANY($1))
            ORDER BY n.nspname, c.cfgname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_ts_config")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let schema: String = row.try_get("schema_name")?;
        let name: String = row.try_get("config_name")?;
        let parser_schema: String = row.try_get("parser_schema")?;
        let parser_name: String = row.try_get("parser_name")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        let id = ObjectId::new(schema.clone(), name.clone());
        out.insert(
            id,
            TsConfigCache {
                schema,
                name,
                parser: ObjectId::new(parser_schema, parser_name),
                owner,
                dictionaries: Vec::new(),
            },
        );
    }
    // Load dictionary references from pg_ts_config_map.
    let map_rows = client
        .query(
            r#"
            SELECT DISTINCT
                cn.nspname AS cfg_schema,
                c.cfgname AS cfg_name,
                dn.nspname AS dict_schema,
                d.dictname AS dict_name
            FROM pg_catalog.pg_ts_config_map m
            JOIN pg_catalog.pg_ts_config c ON c.oid = m.mapcfg
            JOIN pg_catalog.pg_namespace cn ON cn.oid = c.cfgnamespace
            JOIN pg_catalog.pg_ts_dict d ON d.oid = m.mapdict
            JOIN pg_catalog.pg_namespace dn ON dn.oid = d.dictnamespace
            WHERE cn.nspname = 'pg_catalog'
               OR ($1::text[] IS NULL AND cn.nspname NOT LIKE 'pg\_%' ESCAPE '\' AND cn.nspname <> 'information_schema')
               OR ($1::text[] IS NOT NULL AND cn.nspname = ANY($1))
            ORDER BY 1, 2, 3, 4
            "#,
            &[schemas],
        )
        .context("Failed to query pg_catalog.pg_ts_config_map")?;
    for row in map_rows {
        let cfg_id = ObjectId::new(
            row.try_get::<_, String>("cfg_schema")?,
            row.try_get::<_, String>("cfg_name")?,
        );
        let dict_id = ObjectId::new(
            row.try_get::<_, String>("dict_schema")?,
            row.try_get::<_, String>("dict_name")?,
        );
        if let Some(cfg) = out.get_mut(&cfg_id) {
            cfg.dictionaries.push(dict_id);
        }
    }
    Ok(out)
}

/// Loads `pg_depend` edges from views (`pg_rewrite` -> `pg_class`) to non-system operators
/// so `DROP OPERATOR` enforces view-to-operator dependencies.
pub(super) fn load_view_operator_deps(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<BTreeMap<ObjectId, Vec<OperatorKey>>> {
    let rows = client
        .query(
            r#"
            SELECT DISTINCT
                vn.nspname AS view_schema,
                vc.relname AS view_name,
                on_ns.nspname AS op_schema,
                o.oprname AS op_name,
                CASE WHEN o.oprleft = 0 THEN NULL ELSE pg_catalog.format_type(o.oprleft, NULL) END AS left_type,
                CASE WHEN o.oprright = 0 THEN NULL ELSE pg_catalog.format_type(o.oprright, NULL) END AS right_type
            FROM pg_catalog.pg_depend d
            JOIN pg_catalog.pg_rewrite rw ON rw.oid = d.objid
            JOIN pg_catalog.pg_class vc ON vc.oid = rw.ev_class
            JOIN pg_catalog.pg_namespace vn ON vn.oid = vc.relnamespace
            JOIN pg_catalog.pg_operator o ON o.oid = d.refobjid
            JOIN pg_catalog.pg_namespace on_ns ON on_ns.oid = o.oprnamespace
            WHERE d.classid = 'pg_catalog.pg_rewrite'::regclass
              AND d.refclassid = 'pg_catalog.pg_operator'::regclass
              AND d.deptype = 'n'
              AND on_ns.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND on_ns.nspname <> 'information_schema'
              AND vn.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND vn.nspname <> 'information_schema'
              AND ($1::text[] IS NULL OR vn.nspname = ANY($1))
            ORDER BY 1, 2, 3, 4, 5, 6
            "#,
            &[schemas],
        )
        .context("Failed to query view-to-operator dependencies in pg_catalog.pg_depend")?;
    let mut out: BTreeMap<ObjectId, Vec<OperatorKey>> = BTreeMap::new();
    for row in rows {
        let view_id = ObjectId::new(
            row.try_get::<_, String>("view_schema")?,
            row.try_get::<_, String>("view_name")?,
        );
        let op_key: OperatorKey = (
            row.try_get("op_schema")?,
            row.try_get("op_name")?,
            row.try_get("left_type")?,
            row.try_get("right_type")?,
        );
        out.entry(view_id).or_default().push(op_key);
    }
    Ok(out)
}
