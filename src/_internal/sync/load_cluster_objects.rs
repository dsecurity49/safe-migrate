//! Loads cluster-wide and non-table privilege catalogs for Cache V15 (`SMCACHE15`):
//! `pg_am`, `pg_tablespace`, `pg_event_trigger`, `pg_default_acl`, and non-table
//! privilege matrices (`pg_namespace`, `pg_proc`, `pg_type`, and sequences).

use super::*;
use crate::_internal::db::cache::{
    AccessMethodCache, AccessMethodKind, DefaultAclCache, EventTriggerCache, TablespaceCache,
};
use crate::_internal::model::relation::{Privilege, PrivilegeMatrix};
use std::collections::{BTreeMap, HashMap};

fn parse_privilege_name(name: &str) -> Option<Privilege> {
    match name {
        "SELECT" => Some(Privilege::Select),
        "INSERT" => Some(Privilege::Insert),
        "UPDATE" => Some(Privilege::Update),
        "DELETE" => Some(Privilege::Delete),
        "TRUNCATE" => Some(Privilege::Truncate),
        "REFERENCES" => Some(Privilege::References),
        "TRIGGER" => Some(Privilege::Trigger),
        "MAINTAIN" => Some(Privilege::Maintain),
        "USAGE" => Some(Privilege::Usage),
        "CREATE" => Some(Privilege::Create),
        "EXECUTE" => Some(Privilege::Execute),
        _ => None,
    }
}

pub(super) fn load_access_methods(
    client: &mut impl GenericClient,
) -> Result<BTreeMap<String, AccessMethodCache>> {
    let query = r#"
        SELECT
            am.amname::text AS am_name,
            am.amtype::text AS am_type,
            n.nspname::text AS handler_schema,
            p.proname::text AS handler_name
        FROM pg_catalog.pg_am am
        LEFT JOIN pg_catalog.pg_proc p ON p.oid = am.amhandler
        LEFT JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        ORDER BY am.amname;
    "#;
    let mut methods = BTreeMap::new();
    for row in client
        .query(query, &[])
        .context("Failed to load pg_am access methods")?
    {
        let name: String = row.try_get("am_name").context("access method name")?;
        let am_type: String = row.try_get("am_type").context("access method type")?;
        let kind = match am_type.as_str() {
            "t" => AccessMethodKind::Table,
            "i" => AccessMethodKind::Index,
            other => anyhow::bail!("unsupported pg_am.amtype '{other}' for '{name}'"),
        };
        let handler_schema: Option<String> = row
            .try_get("handler_schema")
            .context("access method handler schema")?;
        let handler_name: Option<String> = row
            .try_get("handler_name")
            .context("access method handler name")?;
        let handler = match (handler_schema, handler_name) {
            (Some(s), Some(p)) => Some(ObjectId::new(s, format!("{p}(internal)"))),
            _ => None,
        };
        methods.insert(
            name.clone(),
            AccessMethodCache {
                name,
                kind,
                handler,
            },
        );
    }
    Ok(methods)
}

pub(super) fn load_tablespaces(
    client: &mut impl GenericClient,
) -> Result<BTreeMap<String, TablespaceCache>> {
    let query = r#"
        SELECT
            t.spcname::text AS ts_name,
            pg_catalog.pg_get_userbyid(t.spcowner)::text AS owner_name
        FROM pg_catalog.pg_tablespace t
        ORDER BY t.spcname;
    "#;
    let mut tablespaces = BTreeMap::new();
    for row in client
        .query(query, &[])
        .context("Failed to load pg_tablespace catalog")?
    {
        let name: String = row.try_get("ts_name").context("tablespace name")?;
        let owner: Option<String> = row.try_get("owner_name").context("tablespace owner")?;
        tablespaces.insert(name.clone(), TablespaceCache { name, owner });
    }
    Ok(tablespaces)
}

pub(super) fn load_event_triggers(
    client: &mut impl GenericClient,
) -> Result<BTreeMap<String, EventTriggerCache>> {
    let query = r#"
        SELECT
            e.evtname::text AS evt_name,
            e.evtevent::text AS evt_event,
            n.nspname::text AS fn_schema,
            p.proname::text AS fn_name,
            pg_catalog.pg_get_userbyid(e.evtowner)::text AS owner_name,
            e.evtenabled::text AS enabled_mode
        FROM pg_catalog.pg_event_trigger e
        JOIN pg_catalog.pg_proc p ON p.oid = e.evtfoid
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        ORDER BY e.evtname;
    "#;
    let mut triggers = BTreeMap::new();
    for row in client
        .query(query, &[])
        .context("Failed to load pg_event_trigger catalog")?
    {
        let name: String = row.try_get("evt_name").context("event trigger name")?;
        let event: String = row.try_get("evt_event").context("event trigger event")?;
        let fn_schema: String = row
            .try_get("fn_schema")
            .context("event trigger function schema")?;
        let fn_name: String = row
            .try_get("fn_name")
            .context("event trigger function name")?;
        let owner: Option<String> = row.try_get("owner_name").context("event trigger owner")?;
        let enabled_str: String = row
            .try_get("enabled_mode")
            .context("event trigger enabled mode")?;
        let enabled = enabled_str.chars().next().unwrap_or('O');
        triggers.insert(
            name.clone(),
            EventTriggerCache {
                name,
                event,
                function_id: ObjectId::new(fn_schema, format!("{fn_name}()")),
                owner,
                enabled,
            },
        );
    }
    Ok(triggers)
}

pub(super) fn load_default_acls(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
) -> Result<Vec<DefaultAclCache>> {
    let query = r#"
        SELECT
            pg_catalog.pg_get_userbyid(d.defaclrole)::text AS role_name,
            n.nspname::text AS schema_name,
            d.defaclobjtype::text AS obj_type,
            CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                 ELSE pg_catalog.pg_get_userbyid(acl.grantee)::text END AS grantee_name,
            pg_catalog.pg_get_userbyid(acl.grantor)::text AS grantor_name,
            acl.privilege_type::text AS privilege_type,
            acl.is_grantable AS is_grantable
        FROM pg_catalog.pg_default_acl d
        LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl
        WHERE ($1::text[] IS NULL OR d.defaclnamespace = 0 OR n.nspname = ANY($1))
        ORDER BY 1, 2 NULLS FIRST, 3, 4, 5, 6;
    "#;
    let mut acls = Vec::new();
    for row in client
        .query(query, &[schema_values])
        .context("Failed to load pg_default_acl entries")?
    {
        let role: String = row.try_get("role_name").context("default acl role")?;
        let schema: Option<String> = row.try_get("schema_name").context("default acl schema")?;
        let obj_str: String = row.try_get("obj_type").context("default acl objtype")?;
        let objtype = obj_str.chars().next().unwrap_or('r');
        let grantee: String = row.try_get("grantee_name").context("default acl grantee")?;
        let grantor: String = row.try_get("grantor_name").context("default acl grantor")?;
        let privilege: String = row
            .try_get("privilege_type")
            .context("default acl privilege")?;
        let is_grantable: bool = row
            .try_get("is_grantable")
            .context("default acl is_grantable")?;
        acls.push(DefaultAclCache {
            role,
            schema,
            objtype,
            grantee,
            grantor,
            privilege,
            is_grantable,
        });
    }
    Ok(acls)
}

pub(super) struct NonTablePrivileges {
    pub schemas: BTreeMap<String, PrivilegeMatrix>,
    pub functions: BTreeMap<ObjectId, PrivilegeMatrix>,
    pub types: BTreeMap<ObjectId, PrivilegeMatrix>,
    pub sequences: BTreeMap<ObjectId, PrivilegeMatrix>,
}

pub(super) fn load_non_table_privileges(
    client: &mut impl GenericClient,
    schema_values: &Option<Vec<String>>,
    builtin_types: &BuiltinTypeCatalogue,
) -> Result<NonTablePrivileges> {
    let mut schemas: BTreeMap<String, PrivilegeMatrix> = BTreeMap::new();
    let schema_acl_query = r#"
        SELECT
            n.nspname::text AS schema_name,
            CASE WHEN acl.grantee = 0 THEN 'public'
                 ELSE pg_catalog.pg_get_userbyid(acl.grantee)::text END AS grantee_name,
            pg_catalog.pg_get_userbyid(acl.grantor)::text AS grantor_name,
            acl.privilege_type::text AS privilege_type,
            acl.is_grantable AS is_grantable
        FROM pg_catalog.pg_namespace n
        CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) acl
        WHERE n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND n.nspname <> 'information_schema'
          AND acl.grantee <> n.nspowner
          AND ($1::text[] IS NULL OR n.nspname = ANY($1))
        ORDER BY n.nspname, 2, 3, 4;
    "#;
    for row in client
        .query(schema_acl_query, &[schema_values])
        .context("Failed to load schema privileges")?
    {
        let schema_name: String = row
            .try_get("schema_name")
            .context("schema privilege name")?;
        let grantee: String = row
            .try_get("grantee_name")
            .context("schema privilege grantee")?;
        let grantor: String = row
            .try_get("grantor_name")
            .context("schema privilege grantor")?;
        let priv_str: String = row
            .try_get("privilege_type")
            .context("schema privilege type")?;
        let is_grantable: bool = row
            .try_get("is_grantable")
            .context("schema privilege grantable")?;
        if let Some(priv_kind) = parse_privilege_name(&priv_str) {
            schemas.entry(schema_name).or_default().grant_from(
                ObjectId::new("", grantee),
                [priv_kind].into_iter().collect(),
                Some(ObjectId::new("", grantor)),
                is_grantable,
            );
        }
    }

    let mut sequences: BTreeMap<ObjectId, PrivilegeMatrix> = BTreeMap::new();
    let seq_acl_query = r#"
        SELECT
            n.nspname::text AS schema_name,
            c.relname::text AS seq_name,
            CASE WHEN acl.grantee = 0 THEN 'public'
                 ELSE pg_catalog.pg_get_userbyid(acl.grantee)::text END AS grantee_name,
            pg_catalog.pg_get_userbyid(acl.grantor)::text AS grantor_name,
            acl.privilege_type::text AS privilege_type,
            acl.is_grantable AS is_grantable
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        WHERE c.relkind = 'S'
          AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND n.nspname <> 'information_schema'
          AND acl.grantee <> c.relowner
          AND ($1::text[] IS NULL OR n.nspname = ANY($1))
        ORDER BY n.nspname, c.relname, 3, 4, 5;
    "#;
    for row in client
        .query(seq_acl_query, &[schema_values])
        .context("Failed to load sequence privileges")?
    {
        let schema_name: String = row
            .try_get("schema_name")
            .context("sequence privilege schema")?;
        let seq_name: String = row.try_get("seq_name").context("sequence privilege name")?;
        let grantee: String = row
            .try_get("grantee_name")
            .context("sequence privilege grantee")?;
        let grantor: String = row
            .try_get("grantor_name")
            .context("sequence privilege grantor")?;
        let priv_str: String = row
            .try_get("privilege_type")
            .context("sequence privilege type")?;
        let is_grantable: bool = row
            .try_get("is_grantable")
            .context("sequence privilege grantable")?;
        if let Some(priv_kind) = parse_privilege_name(&priv_str) {
            sequences
                .entry(ObjectId::new(schema_name, seq_name))
                .or_default()
                .grant_from(
                    ObjectId::new("", grantee),
                    [priv_kind].into_iter().collect(),
                    Some(ObjectId::new("", grantor)),
                    is_grantable,
                );
        }
    }

    let mut types: BTreeMap<ObjectId, PrivilegeMatrix> = BTreeMap::new();
    let type_acl_query = r#"
        SELECT
            n.nspname::text AS schema_name,
            t.typname::text AS type_name,
            CASE WHEN acl.grantee = 0 THEN 'public'
                 ELSE pg_catalog.pg_get_userbyid(acl.grantee)::text END AS grantee_name,
            pg_catalog.pg_get_userbyid(acl.grantor)::text AS grantor_name,
            acl.privilege_type::text AS privilege_type,
            acl.is_grantable AS is_grantable
        FROM pg_catalog.pg_type t
        JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(t.typacl) acl
        WHERE n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND n.nspname <> 'information_schema'
          AND t.typtype IN ('e', 'd', 'c', 'r', 'm')
          AND acl.grantee <> t.typowner
          AND ($1::text[] IS NULL OR n.nspname = ANY($1))
        ORDER BY n.nspname, t.typname, 3, 4, 5;
    "#;
    for row in client
        .query(type_acl_query, &[schema_values])
        .context("Failed to load type privileges")?
    {
        let schema_name: String = row
            .try_get("schema_name")
            .context("type privilege schema")?;
        let type_name: String = row.try_get("type_name").context("type privilege name")?;
        let grantee: String = row
            .try_get("grantee_name")
            .context("type privilege grantee")?;
        let grantor: String = row
            .try_get("grantor_name")
            .context("type privilege grantor")?;
        let priv_str: String = row
            .try_get("privilege_type")
            .context("type privilege type")?;
        let is_grantable: bool = row
            .try_get("is_grantable")
            .context("type privilege grantable")?;
        if let Some(priv_kind) = parse_privilege_name(&priv_str) {
            types
                .entry(ObjectId::new(schema_name, type_name))
                .or_default()
                .grant_from(
                    ObjectId::new("", grantee),
                    [priv_kind].into_iter().collect(),
                    Some(ObjectId::new("", grantor)),
                    is_grantable,
                );
        }
    }

    let mut functions: BTreeMap<ObjectId, PrivilegeMatrix> = BTreeMap::new();
    let fn_acl_query = r#"
        SELECT
            n.nspname::text AS schema_name,
            p.proname::text AS fn_name,
            COALESCE(
                ARRAY(
                    SELECT format_type(arg_oid, NULL)
                    FROM unnest(p.proargtypes) WITH ORDINALITY AS a(arg_oid, ord)
                    ORDER BY a.ord
                ),
                ARRAY[]::text[]
            ) AS arg_types,
            CASE WHEN acl.grantee = 0 THEN 'public'
                 ELSE pg_catalog.pg_get_userbyid(acl.grantee)::text END AS grantee_name,
            pg_catalog.pg_get_userbyid(acl.grantor)::text AS grantor_name,
            acl.privilege_type::text AS privilege_type,
            acl.is_grantable AS is_grantable
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) acl
        WHERE n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
          AND n.nspname <> 'information_schema'
          AND acl.grantee <> p.proowner
          AND ($1::text[] IS NULL OR n.nspname = ANY($1))
        ORDER BY n.nspname, p.proname, 4, 5, 6;
    "#;
    for row in client
        .query(fn_acl_query, &[schema_values])
        .context("Failed to load routine privileges")?
    {
        let schema_name: String = row
            .try_get("schema_name")
            .context("routine privilege schema")?;
        let fn_name: String = row.try_get("fn_name").context("routine privilege name")?;
        let raw_arg_types: Vec<String> = row
            .try_get("arg_types")
            .context("routine privilege arg_types")?;
        let arg_types: Vec<String> = raw_arg_types
            .iter()
            .map(|t| {
                crate::_internal::analysis::resolver::Resolver::normalize_function_arg_type(
                    t,
                    builtin_types,
                )
                .render()
            })
            .collect();
        let fn_id = ObjectId::new(schema_name, format!("{fn_name}({})", arg_types.join(",")));
        let grantee: String = row
            .try_get("grantee_name")
            .context("routine privilege grantee")?;
        let grantor: String = row
            .try_get("grantor_name")
            .context("routine privilege grantor")?;
        let priv_str: String = row
            .try_get("privilege_type")
            .context("routine privilege type")?;
        let is_grantable: bool = row
            .try_get("is_grantable")
            .context("routine privilege grantable")?;
        if let Some(priv_kind) = parse_privilege_name(&priv_str) {
            functions.entry(fn_id).or_default().grant_from(
                ObjectId::new("", grantee),
                [priv_kind].into_iter().collect(),
                Some(ObjectId::new("", grantor)),
                is_grantable,
            );
        }
    }

    Ok(NonTablePrivileges {
        schemas,
        functions,
        types,
        sequences,
    })
}

pub(super) fn load_foreign_data_wrappers(
    client: &mut impl GenericClient,
    pg_version_num: u32,
) -> Result<BTreeMap<String, crate::_internal::db::cache::ForeignDataWrapperCache>> {
    let query = if pg_version_num >= 190_000 {
        r#"
            SELECT
                fdw.fdwname,
                r.rolname AS owner_name,
                hn.nspname AS handler_schema,
                hp.proname AS handler_name,
                vn.nspname AS validator_schema,
                vp.proname AS validator_name,
                cn.nspname AS connection_schema,
                cp.proname AS connection_name
            FROM pg_catalog.pg_foreign_data_wrapper fdw
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = fdw.fdwowner
            LEFT JOIN pg_catalog.pg_proc hp ON hp.oid = fdw.fdwhandler
            LEFT JOIN pg_catalog.pg_namespace hn ON hn.oid = hp.pronamespace
            LEFT JOIN pg_catalog.pg_proc vp ON vp.oid = fdw.fdwvalidator
            LEFT JOIN pg_catalog.pg_namespace vn ON vn.oid = vp.pronamespace
            LEFT JOIN pg_catalog.pg_proc cp ON cp.oid = fdw.fdwconnection
            LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = cp.pronamespace
            ORDER BY fdw.fdwname
            "#
    } else {
        r#"
            SELECT
                fdw.fdwname,
                r.rolname AS owner_name,
                hn.nspname AS handler_schema,
                hp.proname AS handler_name,
                vn.nspname AS validator_schema,
                vp.proname AS validator_name,
                NULL::text AS connection_schema,
                NULL::text AS connection_name
            FROM pg_catalog.pg_foreign_data_wrapper fdw
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = fdw.fdwowner
            LEFT JOIN pg_catalog.pg_proc hp ON hp.oid = fdw.fdwhandler
            LEFT JOIN pg_catalog.pg_namespace hn ON hn.oid = hp.pronamespace
            LEFT JOIN pg_catalog.pg_proc vp ON vp.oid = fdw.fdwvalidator
            LEFT JOIN pg_catalog.pg_namespace vn ON vn.oid = vp.pronamespace
            ORDER BY fdw.fdwname
            "#
    };
    let rows = client
        .query(query, &[])
        .context("Failed to query pg_foreign_data_wrapper")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let name: String = row.try_get("fdwname")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        let handler_schema: Option<String> = row.try_get("handler_schema")?;
        let handler_name: Option<String> = row.try_get("handler_name")?;
        let validator_schema: Option<String> = row.try_get("validator_schema")?;
        let validator_name: Option<String> = row.try_get("validator_name")?;
        let connection_schema: Option<String> = row.try_get("connection_schema")?;
        let connection_name: Option<String> = row.try_get("connection_name")?;
        let handler = match (handler_schema, handler_name) {
            (Some(s), Some(n)) => Some(ObjectId::new(s, format!("{n}()"))),
            _ => None,
        };
        let validator = match (validator_schema, validator_name) {
            (Some(s), Some(n)) => Some(ObjectId::new(s, format!("{n}(text[],oid)"))),
            _ => None,
        };
        let connection_handler = match (connection_schema, connection_name) {
            (Some(s), Some(n)) => Some(ObjectId::new(s, format!("{n}(oid,oid)"))),
            _ => None,
        };
        out.insert(
            name.clone(),
            crate::_internal::db::cache::ForeignDataWrapperCache {
                name,
                owner,
                handler,
                validator,
                connection_handler,
            },
        );
    }
    Ok(out)
}

pub(super) fn load_foreign_servers(
    client: &mut impl GenericClient,
) -> Result<BTreeMap<String, crate::_internal::db::cache::ForeignServerCache>> {
    let rows = client
        .query(
            r#"
            SELECT
                s.srvname,
                fdw.fdwname,
                s.srvtype,
                s.srvversion,
                r.rolname AS owner_name
            FROM pg_catalog.pg_foreign_server s
            JOIN pg_catalog.pg_foreign_data_wrapper fdw ON fdw.oid = s.srvfdw
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = s.srvowner
            ORDER BY s.srvname
            "#,
            &[],
        )
        .context("Failed to query pg_foreign_server")?;
    let mut out = BTreeMap::new();
    for row in rows {
        let name: String = row.try_get("srvname")?;
        let fdw_name: String = row.try_get("fdwname")?;
        let server_type: Option<String> = row.try_get("srvtype")?;
        let server_version: Option<String> = row.try_get("srvversion")?;
        let owner: Option<String> = row.try_get("owner_name")?;
        out.insert(
            name.clone(),
            crate::_internal::db::cache::ForeignServerCache {
                name,
                fdw_name,
                server_type,
                server_version,
                owner,
            },
        );
    }
    Ok(out)
}

/// Loads `(role_or_PUBLIC, server_name)` pairs from the PUBLIC-readable `pg_user_mappings` view
/// without reading `umoptions` so credentials/passwords are never queried or cached.
/// Returns `Ok(None)` if the synchronizing role lacks privilege (`42501`) on `pg_user_mappings`.
pub(super) fn load_user_mappings(
    client: &mut impl GenericClient,
) -> Result<Option<std::collections::BTreeSet<(String, String)>>> {
    let query = r#"
        SELECT
            CASE WHEN umuser = 0 THEN 'PUBLIC' ELSE COALESCE(usename::text, 'PUBLIC') END AS role_name,
            srvname::text AS server_name
        FROM pg_catalog.pg_user_mappings
        ORDER BY 1, 2
    "#;
    let Some(rows) = super::load_replication::query_optional_on_privilege(
        client,
        "sm_v14_user_mappings",
        query,
        "user mappings",
    )?
    else {
        return Ok(None);
    };
    let mut out = std::collections::BTreeSet::new();
    for row in rows {
        let role: String = row.try_get("role_name")?;
        let server_name: String = row.try_get("server_name")?;
        out.insert((role, server_name));
    }
    Ok(Some(out))
}

pub(super) fn load_foreign_table_servers(
    client: &mut impl GenericClient,
    schemas: &Option<Vec<String>>,
) -> Result<HashMap<ObjectId, String>> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                c.relname AS table_name,
                s.srvname AS server_name
            FROM pg_catalog.pg_foreign_table ft
            JOIN pg_catalog.pg_class c ON c.oid = ft.ftrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_catalog.pg_foreign_server s ON s.oid = ft.ftserver
            WHERE ($1::text[] IS NULL OR n.nspname = ANY($1))
            ORDER BY n.nspname, c.relname
            "#,
            &[schemas],
        )
        .context("Failed to query pg_foreign_table")?;
    let mut out = HashMap::new();
    for row in rows {
        let schema_name: String = row.try_get("schema_name")?;
        let table_name: String = row.try_get("table_name")?;
        let server_name: String = row.try_get("server_name")?;
        out.insert(ObjectId::new(schema_name, table_name), server_name);
    }
    Ok(out)
}
