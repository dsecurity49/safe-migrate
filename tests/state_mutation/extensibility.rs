use super::*;
use safe_migrate::_internal::db::cache::{
    AccessMethodCache, CAPABILITY_ACCESS_METHODS, CAPABILITY_EXTENSIBILITY, LanguageCache,
    OperatorCache, OperatorKey, TsParserCache, TsTemplateCache,
};
use safe_migrate::_internal::model::collation::CollationCatalogue;
use safe_migrate::_internal::model::index::ResolvedName;
use safe_migrate::_internal::model::opclass::OpclassCatalogue;
use std::collections::BTreeMap;

fn has_rule(violations: &[Violation], rule_id: &str) -> bool {
    violations.iter().any(|v| v.rule_id == rule_id)
}

fn extensibility_synced_cache() -> safe_migrate::_internal::db::cache::DbCache {
    let mut cache = synced_cache();
    cache.capability_bits |= CAPABILITY_EXTENSIBILITY | CAPABILITY_ACCESS_METHODS;
    let mut ams = BTreeMap::new();
    for name in ["btree", "hash", "gist"] {
        ams.insert(
            name.to_string(),
            AccessMethodCache {
                name: name.to_string(),
                kind: safe_migrate::_internal::db::cache::AccessMethodKind::Index,
                handler: None,
            },
        );
    }
    cache.access_methods = Some(ams);
    cache.languages = Some(BTreeMap::new());
    cache.transforms = Some(BTreeMap::new());
    cache.operators = Some(BTreeMap::new());
    cache.opfamilies = Some(BTreeMap::new());
    cache.conversions = Some(BTreeMap::new());
    let mut parsers = BTreeMap::new();
    parsers.insert(
        ObjectId::new("pg_catalog", "default"),
        TsParserCache {
            schema: "pg_catalog".to_string(),
            name: "default".to_string(),
        },
    );
    cache.ts_parsers = Some(parsers);
    let mut templates = BTreeMap::new();
    templates.insert(
        ObjectId::new("pg_catalog", "simple"),
        TsTemplateCache {
            schema: "pg_catalog".to_string(),
            name: "simple".to_string(),
        },
    );
    cache.ts_templates = Some(templates);
    cache.ts_dicts = Some(BTreeMap::new());
    cache.ts_configs = Some(BTreeMap::new());
    cache.view_operator_deps = Some(BTreeMap::new());
    cache.opclasses = Some(OpclassCatalogue::default());
    cache.collations = Some(CollationCatalogue::from_entries(vec![
        ResolvedName {
            schema: "pg_catalog".to_string(),
            name: "C".to_string(),
        },
        ResolvedName {
            schema: "pg_catalog".to_string(),
            name: "POSIX".to_string(),
        },
    ]));
    let app_role = object_id("", "app_user");
    cache.roles.insert(
        app_role.clone(),
        RoleState {
            id: app_role,
            can_login: true,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    cache
}

#[test]
fn language_create_trusted_procedural_shim_and_lifecycle() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    // Exercises the pre-parse shim for TRUSTED / PROCEDURAL modifiers (missing in squawk-parser 2.72.0).
    let sql = r#"
        CREATE TRUSTED PROCEDURAL LANGUAGE plsample;
        GRANT USAGE ON LANGUAGE plsample TO app_user;
        ALTER LANGUAGE plsample OWNER TO app_user;
        ALTER LANGUAGE plsample RENAME TO plsample_v2;
        DROP LANGUAGE plsample_v2;
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "parse-error"),
        "CREATE TRUSTED PROCEDURAL LANGUAGE must parse cleanly via shim: {violations:?}"
    );
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "valid language lifecycle must not conflict: {violations:?}"
    );
    assert!(!state.local.languages.contains_key("plsample_v2"));
}

#[test]
fn language_trusted_flag_and_grant_missing_language_conflict() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let sql = r#"
        CREATE TRUSTED LANGUAGE pl_ok;
        CREATE PROCEDURAL LANGUAGE pl_untrusted;
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(!has_rule(&violations, "chain-conflict"));
    assert!(state.local.languages["pl_ok"].trusted);
    assert!(!state.local.languages["pl_untrusted"].trusted);

    // GRANT USAGE ON LANGUAGE against a nonexistent language conflicts when authoritative.
    let v_bad = engine
        .analyze(
            "GRANT USAGE ON LANGUAGE nonexistent_lang TO app_user;",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v_bad, "chain-conflict"),
        "granting usage on missing language must conflict: {v_bad:?}"
    );
}

#[test]
fn transform_lifecycle_and_language_drop_restrict_and_cascade() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let setup_sql = r#"
        CREATE LANGUAGE plpython3u;
        CREATE TRANSFORM FOR integer LANGUAGE plpython3u (
            FROM SQL WITH FUNCTION public.int_to_py(internal),
            TO SQL WITH FUNCTION public.py_to_int(internal)
        );
    "#;
    let v_setup = engine.analyze(setup_sql, &mut state).unwrap();
    assert!(
        !has_rule(&v_setup, "chain-conflict"),
        "transform setup failed: {v_setup:?}"
    );
    assert_eq!(state.local.transforms.len(), 1);

    // Dropping the language without CASCADE conflicts because the transform depends on it.
    let v_restrict = engine
        .analyze("DROP LANGUAGE plpython3u;", &mut state)
        .unwrap();
    assert!(
        has_rule(&v_restrict, "chain-conflict"),
        "DROP LANGUAGE without CASCADE must conflict when transform depends on it: {v_restrict:?}"
    );

    // Dropping with CASCADE removes both language and dependent transform.
    let v_cascade = engine
        .analyze("DROP LANGUAGE plpython3u CASCADE;", &mut state)
        .unwrap();
    assert!(
        !has_rule(&v_cascade, "chain-conflict"),
        "DROP LANGUAGE CASCADE failed: {v_cascade:?}"
    );
    assert!(state.local.languages.is_empty());
    assert!(state.local.transforms.is_empty());
}

#[test]
fn operator_lifecycle_and_view_dependency_restrict_and_cascade() {
    let engine = setup_engine();
    let mut cache = extensibility_synced_cache();

    let op_key: OperatorKey = (
        "public".to_string(),
        "===".to_string(),
        Some("text".to_string()),
        Some("text".to_string()),
    );
    cache.operators.as_mut().unwrap().insert(
        op_key.clone(),
        OperatorCache {
            schema: "public".to_string(),
            name: "===".to_string(),
            left_type: Some("text".to_string()),
            right_type: Some("text".to_string()),
            owner: Some("postgres".to_string()),
            procedure: Some(ObjectId::new("public", "eq_text")),
        },
    );
    let view_id = ObjectId::new("public", "v_eq_check");
    let view_state = RelationState::new(
        view_id.clone(),
        object_id("", "postgres"),
        0,
        None,
        RelationKind::View,
        Persistence::Permanent,
        0,
    );
    cache.relations.insert(view_id.clone(), view_state);
    cache
        .view_operator_deps
        .as_mut()
        .unwrap()
        .insert(view_id.clone(), vec![op_key.clone()]);

    let mut state = AnalysisState::new(cache);

    // RESTRICT drop must conflict because view v_eq_check depends on operator ===(text, text).
    let v_restrict = engine
        .analyze("DROP OPERATOR public.===(text, text);", &mut state)
        .unwrap();
    assert!(
        has_rule(&v_restrict, "chain-conflict"),
        "DROP OPERATOR without CASCADE must conflict when a view depends on it: {v_restrict:?}"
    );
    assert!(state.local.operators.contains_key(&op_key));

    // CASCADE drop succeeds and cascades the drop to v_eq_check.
    let v_cascade = engine
        .analyze("DROP OPERATOR public.===(text, text) CASCADE;", &mut state)
        .unwrap();
    assert!(
        !has_rule(&v_cascade, "chain-conflict"),
        "DROP OPERATOR CASCADE failed: {v_cascade:?}"
    );
    assert!(!state.local.operators.contains_key(&op_key));
    assert!(matches!(
        state.local.relations.get(&view_id),
        Some(RelationOverlay::Dropped)
    ));
}

#[test]
fn opfamily_and_opclass_lifecycle_rename_and_cascade() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let sql = r#"
        CREATE SCHEMA alt;
        CREATE OPERATOR FAMILY public.custom_fam USING btree;
        CREATE OPERATOR CLASS public.custom_ops FOR TYPE text USING btree FAMILY public.custom_fam AS
            STORAGE text;
        ALTER OPERATOR FAMILY public.custom_fam USING btree RENAME TO custom_fam_v2;
        ALTER OPERATOR CLASS public.custom_ops USING btree SET SCHEMA alt;
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "opfamily/opclass lifecycle failed: {violations:?}"
    );
    assert!(state.local.opclasses.has("alt", "custom_ops", "btree"));
    assert!(
        state
            .local
            .opclasses
            .has_in_family("public", "custom_fam_v2", "btree")
    );

    // Dropping the family without CASCADE conflicts because alt.custom_ops belongs to it.
    let v_restrict = engine
        .analyze(
            "DROP OPERATOR FAMILY public.custom_fam_v2 USING btree;",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v_restrict, "chain-conflict"),
        "DROP OPERATOR FAMILY without CASCADE must conflict when opclass depends on it: {v_restrict:?}"
    );

    // Dropping with CASCADE removes both family and dependent opclass.
    let v_cascade = engine
        .analyze(
            "DROP OPERATOR FAMILY public.custom_fam_v2 USING btree CASCADE;",
            &mut state,
        )
        .unwrap();
    assert!(!has_rule(&v_cascade, "chain-conflict"));
    assert!(!state.local.opclasses.has("alt", "custom_ops", "btree"));
}

#[test]
fn collation_and_conversion_lifecycles() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let sql = r#"
        CREATE SCHEMA alt;
        CREATE COLLATION public.my_coll FROM pg_catalog."C";
        ALTER COLLATION public.my_coll REFRESH VERSION;
        ALTER COLLATION public.my_coll RENAME TO my_coll_v2;
        ALTER COLLATION public.my_coll_v2 SET SCHEMA alt;
        DROP COLLATION alt.my_coll_v2;

        CREATE CONVERSION public.my_conv FOR 'UTF8' TO 'LATIN1' FROM pg_catalog.utf8_to_iso8859_1;
        ALTER CONVERSION public.my_conv RENAME TO my_conv_v2;
        ALTER CONVERSION public.my_conv_v2 SET SCHEMA alt;
        DROP CONVERSION alt.my_conv_v2;
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "collation/conversion lifecycle failed: {violations:?}"
    );
    assert!(!state.local.collations.has("alt", "my_coll_v2"));
    assert!(state.local.conversions.is_empty());

    // Creating a collation FROM a nonexistent collation conflicts.
    let v_bad = engine
        .analyze(
            "CREATE COLLATION public.bad_coll FROM public.does_not_exist;",
            &mut state,
        )
        .unwrap();
    assert!(
        has_rule(&v_bad, "chain-conflict"),
        "CREATE COLLATION FROM missing collation must conflict: {v_bad:?}"
    );
}

#[test]
fn text_search_full_lifecycle_dependencies_and_rollback() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let sql = r#"
        CREATE TEXT SEARCH PARSER public.my_parser (
            START = prsd_start,
            GETTOKEN = prsd_nexttoken,
            END = prsd_end,
            LEXTYPES = prsd_lextype
        );
        CREATE TEXT SEARCH TEMPLATE public.my_tmpl (
            INIT = dsimple_init,
            LEXIZE = dsimple_lexize
        );
        CREATE TEXT SEARCH DICTIONARY public.my_dict (
            TEMPLATE = public.my_tmpl
        );
        CREATE TEXT SEARCH CONFIGURATION public.my_cfg (
            PARSER = public.my_parser
        );
        ALTER TEXT SEARCH CONFIGURATION public.my_cfg
            ADD MAPPING FOR asciiword WITH public.my_dict;
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "text search setup failed: {violations:?}"
    );
    assert!(
        state
            .local
            .ts_parsers
            .contains_key(&ObjectId::new("public", "my_parser"))
    );
    assert!(
        state
            .local
            .ts_templates
            .contains_key(&ObjectId::new("public", "my_tmpl"))
    );
    assert!(
        state
            .local
            .ts_dicts
            .contains_key(&ObjectId::new("public", "my_dict"))
    );
    assert!(
        state
            .local
            .ts_configs
            .contains_key(&ObjectId::new("public", "my_cfg"))
    );

    // Dropping the dictionary without CASCADE conflicts because my_cfg maps to it.
    let v_restrict = engine
        .analyze("DROP TEXT SEARCH DICTIONARY public.my_dict;", &mut state)
        .unwrap();
    assert!(
        has_rule(&v_restrict, "chain-conflict"),
        "DROP TEXT SEARCH DICTIONARY without CASCADE must conflict when config uses it: {v_restrict:?}"
    );

    // Verify transaction + savepoint rollback restores extensibility catalogs cleanly.
    let rollback_sql = r#"
        BEGIN;
        CREATE LANGUAGE temp_lang;
        SAVEPOINT sp1;
        DROP TEXT SEARCH PARSER public.my_parser CASCADE;
        ROLLBACK TO SAVEPOINT sp1;
        ROLLBACK;
    "#;
    let v_rb = engine.analyze(rollback_sql, &mut state).unwrap();
    assert!(
        !has_rule(&v_rb, "chain-conflict"),
        "rollback sequence failed: {v_rb:?}"
    );
    assert!(!state.local.languages.contains_key("temp_lang"));
    assert!(
        state
            .local
            .ts_parsers
            .contains_key(&ObjectId::new("public", "my_parser"))
    );
    assert!(
        state
            .local
            .ts_configs
            .contains_key(&ObjectId::new("public", "my_cfg"))
    );

    // Now drop the parser with CASCADE — removes both parser and dependent configuration.
    let v_cascade = engine
        .analyze(
            "DROP TEXT SEARCH PARSER public.my_parser CASCADE;",
            &mut state,
        )
        .unwrap();
    assert!(!has_rule(&v_cascade, "chain-conflict"));
    assert!(
        !state
            .local
            .ts_parsers
            .contains_key(&ObjectId::new("public", "my_parser"))
    );
    assert!(
        !state
            .local
            .ts_configs
            .contains_key(&ObjectId::new("public", "my_cfg"))
    );
}

#[test]
fn language_seeded_from_cache_detects_duplicate_and_drop() {
    let engine = setup_engine();
    let mut cache = extensibility_synced_cache();
    cache.languages.as_mut().unwrap().insert(
        "plpgsql".to_string(),
        LanguageCache {
            name: "plpgsql".to_string(),
            owner: Some("postgres".to_string()),
            trusted: true,
            handler: None,
            inline_handler: None,
            validator: None,
        },
    );
    let mut state = AnalysisState::new(cache);

    let v_dup = engine
        .analyze("CREATE LANGUAGE plpgsql;", &mut state)
        .unwrap();
    assert!(
        has_rule(&v_dup, "chain-conflict"),
        "duplicate CREATE LANGUAGE without OR REPLACE must conflict: {v_dup:?}"
    );

    let v_rep = engine
        .analyze("CREATE OR REPLACE LANGUAGE plpgsql;", &mut state)
        .unwrap();
    assert!(
        !has_rule(&v_rep, "chain-conflict"),
        "CREATE OR REPLACE LANGUAGE must succeed: {v_rep:?}"
    );
}

#[test]
fn schema_drop_restrict_cascade_and_rename_with_extensibility_objects_and_rollback() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let setup_sql = r#"
        CREATE SCHEMA s1;
        CREATE COLLATION s1.my_coll FROM pg_catalog."C";
        CREATE CONVERSION s1.my_conv FOR 'UTF8' TO 'LATIN1' FROM pg_catalog.utf8_to_iso8859_1;
        CREATE OPERATOR FAMILY s1.my_fam USING btree;
        CREATE OPERATOR CLASS s1.my_ops FOR TYPE text USING btree FAMILY s1.my_fam AS STORAGE text;
        CREATE OPERATOR s1.=== (FUNCTION = pg_catalog.texteq, LEFTARG = text, RIGHTARG = text);
        CREATE TEXT SEARCH DICTIONARY s1.my_dict (TEMPLATE = pg_catalog.simple);
        CREATE TEXT SEARCH CONFIGURATION s1.my_cfg (PARSER = pg_catalog."default");
        ALTER TEXT SEARCH CONFIGURATION s1.my_cfg ADD MAPPING FOR asciiword WITH s1.my_dict;
    "#;
    let v_setup = engine.analyze(setup_sql, &mut state).unwrap();
    assert!(
        !has_rule(&v_setup, "chain-conflict"),
        "schema extensibility setup failed: {v_setup:?}"
    );

    // DROP SCHEMA without CASCADE must conflict because extensibility objects exist in s1.
    let v_restrict = engine.analyze("DROP SCHEMA s1;", &mut state).unwrap();
    assert!(
        has_rule(&v_restrict, "chain-conflict"),
        "DROP SCHEMA without CASCADE must conflict with extensibility objects: {v_restrict:?}"
    );

    // ALTER SCHEMA RENAME TO s2 inside a transaction, then ROLLBACK, must restore s1 cleanly.
    let v_rb = engine
        .analyze("BEGIN; ALTER SCHEMA s1 RENAME TO s2; ROLLBACK;", &mut state)
        .unwrap();
    assert!(
        !has_rule(&v_rb, "chain-conflict"),
        "schema rename + rollback failed: {v_rb:?}"
    );
    assert!(state.local.collations.has("s1", "my_coll"));
    assert!(state.local.opclasses.has("s1", "my_ops", "btree"));
    assert!(
        state
            .local
            .ts_dicts
            .contains_key(&ObjectId::new("s1", "my_dict"))
    );
    assert!(
        !state
            .local
            .ts_dicts
            .contains_key(&ObjectId::new("s2", "my_dict"))
    );

    // Committed ALTER SCHEMA RENAME TO s2 remaps all extensibility objects and internal references.
    let v_ren = engine
        .analyze("ALTER SCHEMA s1 RENAME TO s2;", &mut state)
        .unwrap();
    assert!(
        !has_rule(&v_ren, "chain-conflict"),
        "schema rename failed: {v_ren:?}"
    );
    assert!(state.local.collations.has("s2", "my_coll"));
    assert!(!state.local.collations.has("s1", "my_coll"));
    assert!(state.local.opclasses.has("s2", "my_ops", "btree"));
    assert!(state.local.opclasses.has_in_family("s2", "my_fam", "btree"));
    assert!(
        state
            .local
            .conversions
            .contains_key(&ObjectId::new("s2", "my_conv"))
    );
    assert!(
        state
            .local
            .ts_dicts
            .contains_key(&ObjectId::new("s2", "my_dict"))
    );
    let cfg = &state.local.ts_configs[&ObjectId::new("s2", "my_cfg")];
    assert!(cfg.dictionaries.contains(&ObjectId::new("s2", "my_dict")));

    // DROP SCHEMA s2 CASCADE removes all extensibility objects in s2.
    let v_cascade = engine
        .analyze("DROP SCHEMA s2 CASCADE;", &mut state)
        .unwrap();
    assert!(
        !has_rule(&v_cascade, "chain-conflict"),
        "DROP SCHEMA CASCADE failed: {v_cascade:?}"
    );
    assert!(!state.local.collations.has("s2", "my_coll"));
    assert!(!state.local.opclasses.has("s2", "my_ops", "btree"));
    assert!(state.local.conversions.is_empty());
    assert!(state.local.operators.is_empty());
    assert!(state.local.opfamilies.is_empty());
    assert!(state.local.ts_dicts.is_empty());
    assert!(state.local.ts_configs.is_empty());
}

#[test]
fn operator_none_arg_and_type_alias_canonicalization() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    // Unary prefix operator created with LEFTARG = NONE and RIGHTARG = int4 must match
    // DROP OPERATOR (NONE, integer) after canonicalization.
    let sql = r#"
        CREATE OPERATOR public.@@ (
            FUNCTION = pg_catalog.int4um,
            LEFTARG = NONE,
            RIGHTARG = int4
        );
        DROP OPERATOR public.@@(NONE, integer);
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "operator NONE + type alias canonicalization failed: {violations:?}"
    );
    assert!(state.local.operators.is_empty());
}

#[test]
fn unqualified_extensibility_alter_and_drop_follow_search_path() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(extensibility_synced_cache());

    let sql = r#"
        CREATE SCHEMA s1;
        CREATE SCHEMA s2;
        CREATE COLLATION s2.c1 FROM pg_catalog."C";
        CREATE CONVERSION s2.cv1 FOR 'UTF8' TO 'LATIN1' FROM pg_catalog.utf8_to_iso8859_1;
        CREATE OPERATOR FAMILY s2.f1 USING btree;
        CREATE OPERATOR CLASS s2.oc1 FOR TYPE text USING btree FAMILY s2.f1 AS STORAGE text;
        SET search_path TO s1, s2;
        ALTER COLLATION c1 REFRESH VERSION;
        DROP COLLATION c1;
        ALTER CONVERSION cv1 RENAME TO cv2;
        DROP CONVERSION cv2;
        ALTER OPERATOR CLASS oc1 USING btree RENAME TO oc2;
        DROP OPERATOR CLASS oc2 USING btree;
        ALTER OPERATOR FAMILY f1 USING btree RENAME TO f2;
        DROP OPERATOR FAMILY f2 USING btree;
    "#;
    let violations = engine.analyze(sql, &mut state).unwrap();
    assert!(
        !has_rule(&violations, "chain-conflict"),
        "unqualified extensibility search_path lookup failed: {violations:?}"
    );
    assert!(!state.local.collations.has("s2", "c1"));
    assert!(state.local.conversions.is_empty());
    assert!(!state.local.opclasses.has("s2", "oc2", "btree"));
    assert!(state.local.opfamilies.is_empty());
}

#[test]
fn drop_language_cascade_drops_dependent_functions_and_their_triggers() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup = engine
        .analyze(
            "CREATE LANGUAGE custom_lang;
             CREATE TABLE lang_tbl (id int);
             CREATE FUNCTION lang_trig_fn() RETURNS trigger LANGUAGE custom_lang AS $$ BEGIN RETURN NEW; END; $$;
             CREATE TRIGGER lang_tr BEFORE INSERT ON lang_tbl FOR EACH ROW EXECUTE FUNCTION lang_trig_fn();",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed: {setup:?}"
    );

    let drop_res = engine
        .analyze("DROP LANGUAGE custom_lang CASCADE;", &mut state)
        .unwrap();
    assert!(
        !drop_res.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP LANGUAGE CASCADE should succeed: {drop_res:?}"
    );
    assert!(
        matches!(
            state
                .local
                .functions
                .get(&object_id("public", "lang_trig_fn()")),
            Some(FunctionOverlay::Dropped)
        ),
        "dependent function must be dropped by DROP LANGUAGE CASCADE"
    );
    let rel = match state.local.relations.get(&object_id("public", "lang_tbl")) {
        Some(RelationOverlay::Present(r)) => r,
        other => panic!("expected lang_tbl, got {other:?}"),
    };
    assert!(
        !rel.triggers.contains("lang_tr"),
        "trigger depending on dropped language function must also be cascade-dropped"
    );
}

#[test]
fn collation_drop_checks_dependents_and_rename_remaps_column_collations() {
    let engine = setup_engine();
    let mut state = setup_state();
    let setup_v = engine
        .analyze(
            r#"CREATE COLLATION custom_coll (provider = libc, locale = 'C');
               CREATE TABLE coll_users (name text COLLATE custom_coll);"#,
            &mut state,
        )
        .unwrap();
    assert!(
        !setup_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed: {setup_v:#?}"
    );

    let mut drop_state = state.clone();
    let drop_v = engine
        .analyze("DROP COLLATION custom_coll;", &mut drop_state)
        .unwrap();
    assert!(
        drop_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "DROP COLLATION RESTRICT must conflict when a column uses the collation: {drop_v:#?}"
    );

    let rename_v = engine
        .analyze(
            "ALTER COLLATION custom_coll RENAME TO custom_coll_v2;",
            &mut state,
        )
        .unwrap();
    assert!(
        !rename_v.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER COLLATION RENAME should succeed: {rename_v:#?}"
    );
    let Some(RelationOverlay::Present(rel)) = state
        .local
        .relations
        .get(&object_id("public", "coll_users"))
    else {
        panic!("coll_users must remain present");
    };
    assert_eq!(
        rel.column_collations.get("name").map(String::as_str),
        Some("custom_coll_v2"),
        "renaming a collation must remap column_collations"
    );

    let mut schema_state = setup_state();
    let schema_setup = engine
        .analyze(
            r#"CREATE SCHEMA s1;
               CREATE SCHEMA s2;
               CREATE COLLATION s2.my_coll (provider = libc, locale = 'C');
               SET search_path TO s1, s2;
               CREATE TABLE s2.coll_items (label text COLLATE my_coll);
               ALTER COLLATION s2.my_coll SET SCHEMA s1;"#,
            &mut schema_state,
        )
        .unwrap();
    assert!(
        !schema_setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "moving collation to an earlier search_path schema should succeed: {schema_setup:#?}"
    );
    let Some(RelationOverlay::Present(moved_rel)) = schema_state
        .local
        .relations
        .get(&object_id("s2", "coll_items"))
    else {
        panic!("s2.coll_items must remain present");
    };
    assert_eq!(
        moved_rel.column_collations.get("label").map(String::as_str),
        Some("s1.my_coll"),
        "SET SCHEMA must remap unqualified column_collations before updating the collation catalogue"
    );
}

#[test]
fn create_index_unknown_access_method_respects_authoritative_flag() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_cache());
    state.local.access_methods_authoritative = false;
    let v = engine
        .analyze(
            "CREATE TABLE docs (body text);
             CREATE INDEX docs_bm25 ON docs USING custom_am (body);",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|x| x.rule_id == "chain-conflict"),
        "unknown access method must not conflict when access_methods_authoritative is false: {v:#?}"
    );
}
