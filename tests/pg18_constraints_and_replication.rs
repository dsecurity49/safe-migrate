use crate::common::*;
use safe_migrate::_internal::analysis::facts::{
    AttributeFact, PublicationObjectFact, PublicationRowFilter, PublicationScope,
};
use safe_migrate::_internal::analysis::state::{AnalysisState, RelationOverlay};
use safe_migrate::_internal::ast::identifiers::{Ident, ObjectId, QualifiedName};
use safe_migrate::_internal::db::cache::DbCache;
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::relation::{
    GeneratedColumnKind, GeneratedColumnState, Persistence, RelationKind, RelationState,
};
use safe_migrate::_internal::model::replication::PublicationState;
use safe_migrate::_internal::report::violations::ViolationTier;

fn synced_pg_cache(pg_version_num: u32) -> DbCache {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(pg_version_num);
    cache
}

fn make_table(name: &str, cols: &[(&str, &str, bool)], rows: u64) -> RelationState {
    let mut rel = RelationState::new(
        ObjectId::new("public", name),
        ObjectId::new("", "postgres"),
        0,
        Some(rows),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns = cols
        .iter()
        .map(|(n, ty, nullable)| {
            Column::migration_created(n.to_string(), Some(ty.to_string()), *nullable, None)
        })
        .collect();
    rel.columns_complete = true;
    rel
}

#[test]
fn omitted_generated_storage_defaults_to_virtual_and_gates_pg18() {
    let engine = setup_engine();

    let mut pg17 = AnalysisState::new(synced_pg_cache(170_000));
    let v17 = engine
        .analyze(
            "CREATE TABLE public.items (id bigint, doubled bigint GENERATED ALWAYS AS (id * 2));",
            &mut pg17,
        )
        .unwrap();
    assert!(
        v17.iter().any(|v| v.rule_id == "chain-conflict"),
        "omitted STORED/VIRTUAL defaults to VIRTUAL and must conflict on PG 17: {v17:?}"
    );

    let mut pg18 = AnalysisState::new(synced_pg_cache(180_000));
    let v18 = engine
        .analyze(
            "CREATE TABLE public.items (id bigint, doubled bigint GENERATED ALWAYS AS (id * 2));",
            &mut pg18,
        )
        .unwrap();
    assert!(
        !v18.iter().any(|v| v.rule_id == "chain-conflict"),
        "omitted STORED/VIRTUAL must succeed on PG 18: {v18:?}"
    );
    let Some(RelationOverlay::Present(rel)) =
        pg18.local.relations.get(&ObjectId::new("public", "items"))
    else {
        panic!("items table should be created");
    };
    assert_eq!(
        rel.generated_columns.get("doubled").map(|g| g.kind),
        Some(GeneratedColumnKind::Virtual)
    );
}

#[test]
fn create_table_not_enforced_and_table_level_not_null_and_without_overlaps() {
    let engine = setup_engine();

    let mut cache17 = synced_pg_cache(170_000);
    cache17.relations.insert(
        ObjectId::new("public", "parents"),
        make_table("parents", &[("id", "bigint", false)], 10),
    );
    cache17.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "parents"),
        name: "parents_pkey".into(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".into()),
        backing_index: Some(ObjectId::new("public", "parents_pkey")),
    });
    let mut s17 = AnalysisState::new(cache17.clone());
    let v_fk17 = engine
        .analyze(
            "CREATE TABLE public.children (id bigint, parent_id bigint REFERENCES public.parents(id) NOT ENFORCED);",
            &mut s17,
        )
        .unwrap();
    assert!(
        v_fk17.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE TABLE NOT ENFORCED FK must conflict on PG 17: {v_fk17:?}"
    );

    let mut s17_nn = AnalysisState::new(cache17.clone());
    let v_nn17 = engine
        .analyze(
            "CREATE TABLE public.docs (id bigint, body text, CONSTRAINT docs_body_nn NOT NULL body);",
            &mut s17_nn,
        )
        .unwrap();
    assert!(
        v_nn17.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE TABLE table-level NOT NULL must conflict on PG 17: {v_nn17:?}"
    );

    let mut s17_wo = AnalysisState::new(cache17);
    let v_wo17 = engine
        .analyze(
            "CREATE TABLE public.bookings (id bigint, during daterange);
             ALTER TABLE public.bookings ADD CONSTRAINT bookings_uq UNIQUE (id, during WITHOUT OVERLAPS);",
            &mut s17_wo,
        )
        .unwrap();
    assert!(
        v_wo17.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER TABLE ADD UNIQUE WITHOUT OVERLAPS must conflict on PG 17: {v_wo17:?}"
    );

    // PG 18 accepts table-level NOT NULL and sets column non-nullable + ConstraintState.
    let mut s18 = AnalysisState::new(synced_pg_cache(180_000));
    let v18 = engine
        .analyze(
            "CREATE TABLE public.docs (id bigint, body text, CONSTRAINT docs_body_nn NOT NULL body);",
            &mut s18,
        )
        .unwrap();
    assert!(
        !v18.iter().any(|v| v.rule_id == "chain-conflict"),
        "CREATE TABLE table-level NOT NULL must succeed on PG 18: {v18:?}"
    );
    let Some(RelationOverlay::Present(docs)) =
        s18.local.relations.get(&ObjectId::new("public", "docs"))
    else {
        panic!("docs created");
    };
    assert!(
        !docs.get_column("body").expect("body col").is_nullable,
        "table-level NOT NULL must mark column non-nullable"
    );
    assert!(
        s18.local
            .constraints
            .contains_key(&(ObjectId::new("public", "docs"), "docs_body_nn".into()))
    );
}

#[test]
fn validate_constraint_rejects_not_enforced_and_alter_constraint_propagates_to_partitions() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));

    let v_setup = engine
        .analyze(
            "CREATE TABLE public.parents (id bigint PRIMARY KEY);
             CREATE TABLE public.events (id bigint, parent_id bigint, created_at date) PARTITION BY RANGE (created_at);
             CREATE TABLE public.events_2026 PARTITION OF public.events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
             ALTER TABLE public.events ADD CONSTRAINT events_parent_fk FOREIGN KEY (parent_id) REFERENCES public.parents(id) NOT ENFORCED;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "setup should succeed on PG 18: {v_setup:?}"
    );

    // VALIDATE CONSTRAINT on a NOT ENFORCED constraint must conflict.
    let mut s_val = state.clone();
    let v_val = engine
        .analyze(
            "ALTER TABLE public.events VALIDATE CONSTRAINT events_parent_fk;",
            &mut s_val,
        )
        .unwrap();
    assert!(
        v_val.iter().any(|v| v.rule_id == "chain-conflict"),
        "VALIDATE CONSTRAINT on NOT ENFORCED FK must conflict: {v_val:?}"
    );

    // ALTER CONSTRAINT ... ENFORCED marks both parent and cloned partition child FK enforced & validated.
    let v_enf = engine
        .analyze(
            "ALTER TABLE public.events ALTER CONSTRAINT events_parent_fk ENFORCED;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_enf.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER CONSTRAINT ENFORCED should succeed: {v_enf:?}"
    );
    let parent_c = state
        .local
        .constraints
        .get(&(
            ObjectId::new("public", "events"),
            "events_parent_fk".to_string(),
        ))
        .expect("parent constraint");
    assert!(parent_c.enforced && parent_c.validated);
    let child_c = state
        .local
        .constraints
        .iter()
        .find(|((tid, _), c)| {
            *tid == ObjectId::new("public", "events_2026") && c.kind == ConstraintKind::ForeignKey
        })
        .map(|(_, c)| c)
        .expect("child partition FK constraint");
    assert!(
        child_c.enforced && child_c.validated,
        "child partition FK must inherit enforced & validated on ALTER CONSTRAINT ENFORCED"
    );
}

#[test]
fn attach_partition_does_not_adopt_not_enforced_child_fk_for_enforced_parent() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));

    let v = engine
        .analyze(
            "CREATE TABLE public.parents (id bigint PRIMARY KEY);
             CREATE TABLE public.events (id bigint, parent_id bigint, created_at date,
                 CONSTRAINT events_parent_fk FOREIGN KEY (parent_id) REFERENCES public.parents(id)
             ) PARTITION BY RANGE (created_at);
             CREATE TABLE public.events_p1 (id bigint, parent_id bigint, created_at date,
                 CONSTRAINT events_p1_fk FOREIGN KEY (parent_id) REFERENCES public.parents(id) NOT ENFORCED
             );
             ALTER TABLE public.events ATTACH PARTITION public.events_p1 FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter().any(|v| v.rule_id == "chain-conflict"),
        "attach should succeed: {v:?}"
    );
    let enforced_child_fks = state
        .local
        .constraints
        .iter()
        .filter(|((tid, _), c)| {
            *tid == ObjectId::new("public", "events_p1")
                && c.kind == ConstraintKind::ForeignKey
                && c.enforced
        })
        .count();
    assert!(
        enforced_child_fks >= 1,
        "ATTACH PARTITION must clone an enforced FK rather than adopting a NOT ENFORCED child FK"
    );
}

#[test]
fn set_type_and_rename_column_read_publication_rel_columns_and_skip_omitted_row_filter_rename() {
    let mut cache = synced_pg_cache(170_000);
    let tbl = make_table(
        "orders",
        &[("id", "bigint", false), ("tenant_id", "integer", false)],
        10_000,
    );
    cache.relations.insert(tbl.id.clone(), tbl);
    cache.publications.insert(
        "p_orders".to_string(),
        PublicationState {
            name: "p_orders".to_string(),
            owner: Some("postgres".to_string()),
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("public", false)),
                    Ident::new("orders", false),
                ),
                only: false,
                include_partitions: false,
                columns: Some(vec!["id".to_string()]),
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "(tenant_id > 0)".to_string(),
                )),
            }]),
            params: vec![],
            generation: 0,
        },
    );
    cache.publication_rel_columns.insert(
        ("p_orders".to_string(), ObjectId::new("public", "orders")),
        std::collections::BTreeSet::from(["id".to_string(), "tenant_id".to_string()]),
    );

    let engine = setup_engine();

    // Renaming tenant_id (ONLY in WHERE row filter, OMITTED from explicit column list (id))
    // must NOT fire publication-row-filter-eviction.
    let mut s_ren = AnalysisState::new(cache.clone());
    let v_ren = engine
        .analyze(
            "ALTER TABLE public.orders RENAME COLUMN tenant_id TO org_id;",
            &mut s_ren,
        )
        .unwrap();
    assert!(
        !v_ren
            .iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction"),
        "renaming column omitted from explicit column list must not emit publication-row-filter-eviction: {v_ren:?}"
    );

    // Renaming id (IN explicit column list) MUST fire publication-row-filter-eviction.
    let mut s_ren_id = AnalysisState::new(cache);
    let v_ren_id = engine
        .analyze(
            "ALTER TABLE public.orders RENAME COLUMN id TO order_id;",
            &mut s_ren_id,
        )
        .unwrap();
    assert!(
        v_ren_id
            .iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction"),
        "renaming column in explicit column list must emit publication-row-filter-eviction: {v_ren_id:?}"
    );
}

#[test]
fn explicit_column_list_overrides_publish_generated_columns_none_in_pg18() {
    let mut cache = synced_pg_cache(180_000);
    let mut tbl = make_table(
        "invoices",
        &[("id", "bigint", false), ("total", "bigint", false)],
        10_000,
    );
    tbl.columns[1].generated = Some(true);
    tbl.generated_columns.insert(
        "total".to_string(),
        GeneratedColumnState {
            kind: GeneratedColumnKind::Stored,
            expression: Some("id * 2".to_string()),
        },
    );
    cache.relations.insert(tbl.id.clone(), tbl);
    cache.publications.insert(
        "p_inv".to_string(),
        PublicationState {
            name: "p_inv".to_string(),
            owner: Some("postgres".to_string()),
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("public", false)),
                    Ident::new("invoices", false),
                ),
                only: false,
                include_partitions: false,
                columns: Some(vec!["id".to_string(), "total".to_string()]),
                row_filter: None,
            }]),
            params: vec![AttributeFact {
                namespace: None,
                name: "publish_generated_columns".to_string(),
                value: Some("none".to_string()),
            }],
            generation: 0,
        },
    );

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "ALTER TABLE public.invoices RENAME COLUMN total TO grand_total;",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "replicated-table-breaking-ddl"),
        "PG 18 explicit column list overrides publish_generated_columns = none: {v:?}"
    );
}

#[test]
fn alter_publication_narrowing_and_set_options_emit_breaking_ddl() {
    let mut cache = synced_pg_cache(180_000);
    cache.relations.insert(
        ObjectId::new("public", "orders"),
        make_table(
            "orders",
            &[("id", "bigint", false), ("note", "text", true)],
            10_000,
        ),
    );
    cache.publications.insert(
        "p_all".to_string(),
        PublicationState {
            name: "p_all".to_string(),
            owner: Some("postgres".to_string()),
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![],
            generation: 0,
        },
    );
    cache.publications.insert(
        "p_explicit".to_string(),
        PublicationState {
            name: "p_explicit".to_string(),
            owner: Some("postgres".to_string()),
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("public", false)),
                    Ident::new("orders", false),
                ),
                only: false,
                include_partitions: false,
                columns: Some(vec!["id".to_string(), "note".to_string()]),
                row_filter: None,
            }]),
            params: vec![],
            generation: 0,
        },
    );

    let engine = setup_engine();

    // PG rejects SET TABLE on a FOR ALL TABLES publication.
    let mut s_all = AnalysisState::new(cache.clone());
    let v_all = engine
        .analyze(
            "ALTER PUBLICATION p_all SET TABLE public.orders;",
            &mut s_all,
        )
        .unwrap();
    assert!(
        v_all.iter().any(|v| v.rule_id == "chain-conflict"),
        "SET TABLE on FOR ALL TABLES publication must emit chain-conflict: {v_all:?}"
    );

    // Narrowing an explicit column list emits replicated-table-breaking-ddl.
    let mut s_narrow = AnalysisState::new(cache.clone());
    let v_narrow = engine
        .analyze(
            "ALTER PUBLICATION p_explicit SET TABLE public.orders (id);",
            &mut s_narrow,
        )
        .unwrap();
    assert!(
        v_narrow
            .iter()
            .any(|v| v.rule_id == "replicated-table-breaking-ddl"),
        "narrowing explicit column list must emit replicated-table-breaking-ddl: {v_narrow:?}"
    );

    // Removing update/delete/truncate via SET (publish = 'insert') emits Tier1 breaking DDL.
    let mut s_opts = AnalysisState::new(cache);
    let v_opts = engine
        .analyze(
            "ALTER PUBLICATION p_all SET (publish = 'insert');",
            &mut s_opts,
        )
        .unwrap();
    assert!(
        v_opts.iter().any(|v| v.rule_id == "replicated-table-breaking-ddl"
            && v.tier == ViolationTier::Tier1),
        "removing update/delete/truncate via SET (publish = ...) must emit Tier1 replicated-table-breaking-ddl: {v_opts:?}"
    );
}

#[test]
fn alter_constraint_enforced_sizes_by_parent_and_not_null_virtual_set_expression_flags_scan() {
    let mut cache = synced_pg_cache(180_000);
    let parent = make_table("parents", &[("id", "bigint", false)], 2_000_000);
    let child = make_table(
        "children",
        &[("id", "bigint", false), ("parent_id", "bigint", true)],
        100,
    );
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "parents"),
        name: "parents_pkey".into(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".into()),
        backing_index: Some(ObjectId::new("public", "parents_pkey")),
    });

    let engine = setup_engine();
    let mut s_fk = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "ALTER TABLE public.children ADD CONSTRAINT fk_c_p FOREIGN KEY (parent_id) REFERENCES public.parents(id) NOT ENFORCED;",
            &mut s_fk,
        )
        .unwrap();
    let v_enf = engine
        .analyze(
            "ALTER TABLE public.children ALTER CONSTRAINT fk_c_p ENFORCED;",
            &mut s_fk,
        )
        .unwrap();
    let bc = v_enf
        .iter()
        .find(|v| v.rule_id == "blocking-constraint")
        .expect("ALTER CONSTRAINT ENFORCED must emit blocking-constraint");
    assert_eq!(
        bc.tier,
        ViolationTier::Tier1,
        "ALTER CONSTRAINT ENFORCED must size by large parent table (2M rows -> Tier1): {bc:?}"
    );

    let mut big = make_table(
        "metrics",
        &[("id", "bigint", false), ("v", "bigint", false)],
        2_000_000,
    );
    big.columns[1].generated = Some(true);
    big.generated_columns.insert(
        "v".to_string(),
        GeneratedColumnState {
            kind: GeneratedColumnKind::Virtual,
            expression: None,
        },
    );
    cache.relations.insert(big.id.clone(), big);
    let mut s_virt = AnalysisState::new(cache);
    let v_virt = engine
        .analyze(
            "ALTER TABLE public.metrics ALTER COLUMN v SET EXPRESSION AS (id + 1);",
            &mut s_virt,
        )
        .unwrap();
    assert!(
        v_virt.iter().any(|v| v.rule_id == "blocking-constraint"),
        "SET EXPRESSION on NOT NULL VIRTUAL column must emit blocking-constraint: {v_virt:?}"
    );
}

#[test]
fn not_enforced_fk_skipped_by_cascade_and_unindexed_fk_dml_rules() {
    let mut cache = synced_pg_cache(180_000);
    let parent = make_table("parents", &[("id", "bigint", false)], 10_000);
    let child = make_table(
        "children",
        &[("id", "bigint", false), ("parent_id", "bigint", true)],
        2_000_000,
    );
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "parents"),
        name: "parents_pkey".into(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: Some("PRIMARY KEY (id)".into()),
        backing_index: Some(ObjectId::new("public", "parents_pkey")),
    });

    let engine = setup_engine();
    let mut state = AnalysisState::new(cache);
    engine
        .analyze(
            "ALTER TABLE public.children ADD CONSTRAINT fk_c_p FOREIGN KEY (parent_id) REFERENCES public.parents(id) ON DELETE CASCADE NOT ENFORCED;",
            &mut state,
        )
        .unwrap();
    let v = engine
        .analyze("DELETE FROM public.parents WHERE id = 1;", &mut state)
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| x.rule_id == "dml-cascade-delete" || x.rule_id == "dml-unindexed-fk-scan"),
        "NOT ENFORCED FK must not trigger cascade-delete or unindexed-fk-scan: {v:?}"
    );
}
