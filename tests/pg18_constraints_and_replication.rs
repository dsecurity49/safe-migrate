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
            all_sequences: false,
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
            all_sequences: false,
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
            all_sequences: false,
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
            all_sequences: false,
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
            .any(|x| x.rule_id == "cascading-delete-blast-radius"
                || x.rule_id == "unindexed-fk-cascade-scan"),
        "NOT ENFORCED FK must not trigger cascade-delete or unindexed-fk-scan: {v:?}"
    );
}

#[test]
fn temporal_period_foreign_key_matches_without_overlaps_primary_key() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));

    let violations = engine
        .analyze(
            "CREATE TABLE public.room_bookings (
                 room_id int NOT NULL,
                 during daterange NOT NULL,
                 guest_name text,
                 PRIMARY KEY (room_id, during WITHOUT OVERLAPS)
             );
             CREATE TABLE IF NOT EXISTS public.booking_notes (
                 room_id int,
                 during daterange,
                 note text,
                 FOREIGN KEY (room_id, PERIOD during) REFERENCES public.room_bookings (room_id, PERIOD during)
             );",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid PG 18 temporal PERIOD foreign key must not emit chain-conflict: {violations:?}"
    );

    let alter_violations = engine
        .analyze(
            "CREATE TABLE public.booking_tags (room_id int, during daterange, tag text);
             ALTER TABLE public.booking_tags
                 ADD CONSTRAINT booking_tags_fk
                 FOREIGN KEY (room_id, PERIOD during)
                 REFERENCES public.room_bookings (room_id, PERIOD during);",
            &mut state,
        )
        .unwrap();
    assert!(
        !alter_violations
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "ALTER TABLE ADD FOREIGN KEY with PERIOD must not emit chain-conflict: {alter_violations:?}"
    );
}

#[test]
fn temporal_period_fk_rejects_cascading_or_set_actions() {
    let engine = setup_engine();

    for (label, action) in [
        ("ON DELETE CASCADE", "ON DELETE CASCADE"),
        ("ON DELETE SET NULL", "ON DELETE SET NULL"),
        ("ON DELETE SET DEFAULT", "ON DELETE SET DEFAULT"),
        ("ON UPDATE CASCADE", "ON UPDATE CASCADE"),
        ("ON UPDATE SET NULL", "ON UPDATE SET NULL"),
        ("ON UPDATE SET DEFAULT", "ON UPDATE SET DEFAULT"),
    ] {
        let mut state = AnalysisState::new(synced_pg_cache(180_000));
        let sql = format!(
            "CREATE TABLE public.room_bookings (
                 room_id int NOT NULL,
                 during daterange NOT NULL,
                 PRIMARY KEY (room_id, during WITHOUT OVERLAPS)
             );
             CREATE TABLE public.booking_notes (
                 room_id int,
                 during daterange,
                 note text,
                 FOREIGN KEY (room_id, PERIOD during)
                     REFERENCES public.room_bookings (room_id, PERIOD during)
                     {action}
             );"
        );
        let violations = engine.analyze(&sql, &mut state).unwrap();
        assert!(
            violations
                .iter()
                .any(|v| { v.rule_id == "chain-conflict" && v.reason.contains("PERIOD") }),
            "CREATE TABLE PERIOD FK with {label} must emit chain-conflict: {violations:?}"
        );

        let mut alter_state = AnalysisState::new(synced_pg_cache(180_000));
        let alter_sql = format!(
            "CREATE TABLE public.room_bookings (
                 room_id int NOT NULL,
                 during daterange NOT NULL,
                 PRIMARY KEY (room_id, during WITHOUT OVERLAPS)
             );
             CREATE TABLE public.booking_tags (room_id int, during daterange, tag text);
             ALTER TABLE public.booking_tags
                 ADD CONSTRAINT booking_tags_fk
                 FOREIGN KEY (room_id, PERIOD during)
                 REFERENCES public.room_bookings (room_id, PERIOD during)
                 {action};"
        );
        let alter_violations = engine.analyze(&alter_sql, &mut alter_state).unwrap();
        assert!(
            alter_violations
                .iter()
                .any(|v| { v.rule_id == "chain-conflict" && v.reason.contains("PERIOD") }),
            "ALTER TABLE PERIOD FK with {label} must emit chain-conflict: {alter_violations:?}"
        );
    }

    for action in [
        "ON DELETE NO ACTION",
        "ON DELETE RESTRICT",
        "ON UPDATE RESTRICT",
    ] {
        let mut state = AnalysisState::new(synced_pg_cache(180_000));
        let sql = format!(
            "CREATE TABLE public.room_bookings (
                 room_id int NOT NULL,
                 during daterange NOT NULL,
                 PRIMARY KEY (room_id, during WITHOUT OVERLAPS)
             );
             CREATE TABLE public.booking_notes (
                 room_id int,
                 during daterange,
                 note text,
                 FOREIGN KEY (room_id, PERIOD during)
                     REFERENCES public.room_bookings (room_id, PERIOD during)
                     {action}
             );"
        );
        let violations = engine.analyze(&sql, &mut state).unwrap();
        assert!(
            !violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "valid PERIOD FK with {action} must not emit chain-conflict: {violations:?}"
        );
    }
}

#[test]
fn alter_typed_table_rejects_column_structure_changes() {
    let engine = setup_engine();

    // Synced baseline typed table (reloftype populated in RelationState.of_type).
    let mut cache = synced_pg_cache(180_000);
    let mut ledger = make_table(
        "money_ledger",
        &[("amount", "numeric", true), ("currency", "text", true)],
        10,
    );
    ledger.of_type = Some(ObjectId::new("public", "money_amount"));
    cache
        .relations
        .insert(ObjectId::new("public", "money_ledger"), ledger);

    for sql in [
        "ALTER TABLE public.money_ledger ADD COLUMN extra text;",
        "ALTER TABLE public.money_ledger DROP COLUMN currency;",
        "ALTER TABLE public.money_ledger ALTER COLUMN amount TYPE bigint;",
        "ALTER TABLE public.money_ledger RENAME COLUMN currency TO ccy;",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "typed table DDL should emit chain-conflict for `{sql}`: {violations:?}"
        );
    }

    // Setting NOT NULL on a typed table column is allowed by PostgreSQL.
    let mut ok_state = AnalysisState::new(cache);
    let ok_violations = engine
        .analyze(
            "ALTER TABLE public.money_ledger ALTER COLUMN currency SET NOT NULL;",
            &mut ok_state,
        )
        .unwrap();
    assert!(
        !ok_violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "SET NOT NULL on typed table must not emit chain-conflict: {ok_violations:?}"
    );
}

#[test]
fn replica_identity_using_index_rejects_deferrable_unique_constraint() {
    let engine = setup_engine();

    let mut def_state = AnalysisState::new(synced_pg_cache(180_000));
    let def_violations = engine
        .analyze(
            "CREATE TABLE public.def_t (id int NOT NULL, CONSTRAINT def_uq UNIQUE (id) DEFERRABLE);
             ALTER TABLE public.def_t REPLICA IDENTITY USING INDEX def_uq;",
            &mut def_state,
        )
        .unwrap();
    assert!(
        def_violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "REPLICA IDENTITY USING INDEX on DEFERRABLE unique constraint must emit chain-conflict: {def_violations:?}"
    );

    let mut inline_def_state = AnalysisState::new(synced_pg_cache(180_000));
    let inline_def_violations = engine
        .analyze(
            "CREATE TABLE public.inline_def_t (id int NOT NULL UNIQUE DEFERRABLE);
             ALTER TABLE public.inline_def_t REPLICA IDENTITY USING INDEX inline_def_t_id_key;",
            &mut inline_def_state,
        )
        .unwrap();
    assert!(
        inline_def_violations
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "REPLICA IDENTITY USING INDEX on inline UNIQUE DEFERRABLE must emit chain-conflict: {inline_def_violations:?}"
    );

    let mut inline_pk_def_state = AnalysisState::new(synced_pg_cache(180_000));
    let inline_pk_def_violations = engine
        .analyze(
            "CREATE TABLE public.inline_pk_def_t (id int PRIMARY KEY INITIALLY DEFERRED);
             ALTER TABLE public.inline_pk_def_t REPLICA IDENTITY USING INDEX inline_pk_def_t_pkey;",
            &mut inline_pk_def_state,
        )
        .unwrap();
    assert!(
        inline_pk_def_violations
            .iter()
            .any(|v| v.rule_id == "chain-conflict"),
        "REPLICA IDENTITY USING INDEX on inline PRIMARY KEY INITIALLY DEFERRED must emit chain-conflict: {inline_pk_def_violations:?}"
    );

    let mut imm_state = AnalysisState::new(synced_pg_cache(180_000));
    let imm_violations = engine
        .analyze(
            "CREATE TABLE public.imm_t (id int NOT NULL, CONSTRAINT imm_uq UNIQUE (id) NOT DEFERRABLE);
             ALTER TABLE public.imm_t REPLICA IDENTITY USING INDEX imm_uq;",
            &mut imm_state,
        )
        .unwrap();
    assert!(
        !imm_violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "REPLICA IDENTITY USING INDEX on NOT DEFERRABLE unique constraint must succeed: {imm_violations:?}"
    );
}

#[test]
fn publication_row_filter_rejects_user_defined_and_non_immutable_functions() {
    let engine = setup_engine();
    let mut cache = synced_pg_cache(180_000);
    cache.relations.insert(
        ObjectId::new("public", "orders"),
        make_table(
            "orders",
            &[("id", "int", false), ("status", "text", true)],
            10,
        ),
    );

    // Schema-qualified user-defined function in publication WHERE filter.
    let mut s_udf = AnalysisState::new(cache.clone());
    let v_udf = engine
        .analyze(
            "CREATE PUBLICATION pub_udf_rf FOR TABLE public.orders WHERE (public.compute_tax(id) > 0);",
            &mut s_udf,
        )
        .unwrap();
    assert!(
        v_udf.iter().any(|v| v.rule_id == "chain-conflict"),
        "schema-qualified UDF in publication WHERE must emit chain-conflict: {v_udf:?}"
    );

    // Non-immutable built-in function in publication WHERE filter.
    let mut s_vol = AnalysisState::new(cache.clone());
    let v_vol = engine
        .analyze(
            "CREATE PUBLICATION pub_vol_rf FOR TABLE public.orders WHERE (random() > 0.5);",
            &mut s_vol,
        )
        .unwrap();
    assert!(
        v_vol.iter().any(|v| v.rule_id == "chain-conflict"),
        "non-immutable built-in in publication WHERE must emit chain-conflict: {v_vol:?}"
    );

    // Built-in immutable function in publication WHERE filter is allowed.
    let mut s_ok = AnalysisState::new(cache);
    let v_ok = engine
        .analyze(
            "CREATE PUBLICATION pub_ok_rf FOR TABLE public.orders WHERE (lower(status) = 'paid');",
            &mut s_ok,
        )
        .unwrap();
    assert!(
        !v_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "immutable built-in in publication WHERE must succeed: {v_ok:?}"
    );
}

#[test]
fn alter_column_type_rejects_column_in_publication_column_list() {
    let engine = setup_engine();

    // Locally created publication with column list.
    let mut local_state = AnalysisState::new(synced_pg_cache(180_000));
    let v_local = engine
        .analyze(
            "CREATE TABLE public.plans (id int PRIMARY KEY, name text, price_cents int, notes text);
             CREATE PUBLICATION pub_col_list FOR TABLE public.plans (name, price_cents);
             ALTER TABLE public.plans ALTER COLUMN price_cents TYPE bigint;",
            &mut local_state,
        )
        .unwrap();
    assert!(
        v_local.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER COLUMN TYPE on column in publication column list must emit chain-conflict: {v_local:?}"
    );

    // Cached publication with column list populated in publication_rel_columns.
    let mut cache = synced_pg_cache(180_000);
    cache.relations.insert(
        ObjectId::new("public", "plans"),
        make_table(
            "plans",
            &[
                ("id", "int", false),
                ("name", "text", true),
                ("price_cents", "int", false),
                ("notes", "text", true),
            ],
            10,
        ),
    );
    cache.publications.insert(
        "pub_col_list".into(),
        PublicationState {
            name: "pub_col_list".into(),
            owner: Some("postgres".into()),
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("public", false)),
                    Ident::new("plans", false),
                ),
                only: false,
                include_partitions: true,
                columns: Some(vec!["name".into(), "price_cents".into()]),
                row_filter: None,
            }]),
            params: Default::default(),
            generation: 0,
            all_sequences: false,
        },
    );
    cache.publication_rel_columns.insert(
        ("pub_col_list".into(), ObjectId::new("public", "plans")),
        ["name".to_string(), "price_cents".to_string()]
            .into_iter()
            .collect(),
    );

    let mut cached_state = AnalysisState::new(cache.clone());
    let v_cached = engine
        .analyze(
            "ALTER TABLE public.plans ALTER COLUMN price_cents TYPE bigint;",
            &mut cached_state,
        )
        .unwrap();
    assert!(
        v_cached.iter().any(|v| v.rule_id == "chain-conflict"),
        "cached publication column list must block ALTER COLUMN TYPE: {v_cached:?}"
    );

    // Altering an unpublished column on the same table is allowed.
    let mut ok_state = AnalysisState::new(cache);
    let v_ok = engine
        .analyze(
            "ALTER TABLE public.plans ALTER COLUMN notes TYPE varchar(200);",
            &mut ok_state,
        )
        .unwrap();
    assert!(
        !v_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "altering column outside publication column list must not emit chain-conflict: {v_ok:?}"
    );
}

#[test]
fn copy_freeze_on_foreign_table_emits_chain_conflict() {
    let engine = setup_engine();
    let mut cache = synced_pg_cache(180_000);
    let mut ft = RelationState::new(
        ObjectId::new("public", "ext_csv_feed"),
        ObjectId::new("", "postgres"),
        0,
        None,
        RelationKind::ForeignTable,
        Persistence::Permanent,
        0,
    );
    ft.columns = vec![Column::migration_created(
        "line".into(),
        Some("text".into()),
        true,
        None,
    )];
    ft.columns_complete = true;
    cache
        .relations
        .insert(ObjectId::new("public", "ext_csv_feed"), ft);

    for sql in [
        "COPY public.ext_csv_feed FROM '/dev/null' WITH (FREEZE);",
        "COPY public.ext_csv_feed FROM '/dev/null' FREEZE;",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "COPY FREEZE on foreign table must emit chain-conflict for `{sql}`: {violations:?}"
        );
    }

    // COPY without FREEZE (or FREEZE false) on a foreign table does not conflict.
    for sql in [
        "COPY public.ext_csv_feed FROM '/dev/null';",
        "COPY public.ext_csv_feed FROM '/dev/null' WITH (FREEZE false);",
        "COPY public.ext_csv_feed FROM '/dev/null' WITH (FREEZE 'f');",
        "COPY public.ext_csv_feed FROM '/dev/null' WITH (FREEZE 'n');",
    ] {
        let mut state = AnalysisState::new(cache.clone());
        let violations = engine.analyze(sql, &mut state).unwrap();
        assert!(
            !violations.iter().any(|v| v.rule_id == "chain-conflict"),
            "non-FREEZE COPY on foreign table must not emit chain-conflict for `{sql}`: {violations:?}"
        );
    }
}

#[test]
fn on_conflict_do_update_rejects_without_overlaps_temporal_pk() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));

    let violations = engine
        .analyze(
            "CREATE TABLE public.room_bookings (
                 room_id int NOT NULL,
                 during daterange NOT NULL,
                 guest_name text,
                 PRIMARY KEY (room_id, during WITHOUT OVERLAPS)
             );
             INSERT INTO public.room_bookings VALUES (101, '[2026-01-01,2026-01-05)', 'Dup')
                 ON CONFLICT (room_id, during) DO UPDATE SET guest_name = EXCLUDED.guest_name;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().any(|v| v.rule_id == "chain-conflict"),
        "ON CONFLICT (cols) DO UPDATE against WITHOUT OVERLAPS temporal PK must emit chain-conflict: {violations:?}"
    );
}

#[test]
fn validate_constraint_rejects_primary_key_and_unique_constraints() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    let setup = engine
        .analyze(
            "CREATE TABLE public.orders (id bigint PRIMARY KEY, email text UNIQUE, amount numeric, CHECK (amount > 0) NOT VALID);",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "{setup:?}"
    );

    for sql in [
        "ALTER TABLE public.orders VALIDATE CONSTRAINT orders_pkey;",
        "ALTER TABLE public.orders VALIDATE CONSTRAINT orders_email_key;",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }

    // Valid CHECK constraint validation still succeeds.
    let mut s_ok = state.clone();
    let v_ok = engine
        .analyze(
            "ALTER TABLE public.orders VALIDATE CONSTRAINT orders_amount_check;",
            &mut s_ok,
        )
        .unwrap();
    assert!(
        !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected CHECK validation to succeed, got: {v_ok:?}"
    );
}

#[test]
fn index_include_rejects_gin_brin_hash_spgist_and_alter_index_rejects_zero_column() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    engine
        .analyze(
            "CREATE TABLE public.docs (id bigint, metadata jsonb, body text);
             CREATE INDEX idx_docs_expr ON public.docs ((lower(body)));",
            &mut state,
        )
        .unwrap();

    for sql in [
        "CREATE INDEX idx_gin_inc ON public.docs USING gin (metadata) INCLUDE (id);",
        "CREATE INDEX idx_brin_inc ON public.docs USING brin (id) INCLUDE (body);",
        "CREATE INDEX idx_hash_inc ON public.docs USING hash (id) INCLUDE (body);",
        "CREATE INDEX idx_spgist_inc ON public.docs USING spgist (body) INCLUDE (id);",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }
    let mut s_zero = state.clone();
    assert!(
        engine
            .analyze(
                "ALTER INDEX public.idx_docs_expr ALTER COLUMN 0 SET STATISTICS 100;",
                &mut s_zero,
            )
            .is_err(),
        "expected parse error for zero column number in ALTER INDEX"
    );

    // B-tree INCLUDE and positive column number still succeed.
    for sql in [
        "CREATE INDEX idx_btree_inc ON public.docs USING btree (id) INCLUDE (body);",
        "ALTER INDEX public.idx_docs_expr ALTER COLUMN 1 SET STATISTICS 100;",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected success for `{sql}`, got: {v:?}"
        );
    }
}

#[test]
fn aggregate_builtin_sfunc_operator_deps_and_variadic_array_validation() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));

    // EX023: builtin SFUNC int4pl(integer, integer) does not match (integer, text)
    let mut s_agg = state.clone();
    let v_agg = engine
        .analyze(
            "CREATE AGGREGATE public.bad_agg2(text) (SFUNC = int4pl, STYPE = int);",
            &mut s_agg,
        )
        .unwrap();
    assert!(
        v_agg.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected EX023 conflict, got: {v_agg:?}"
    );

    // Valid builtin SFUNC matches (integer, integer)
    let mut s_agg_ok = state.clone();
    let v_agg_ok = engine
        .analyze(
            "CREATE AGGREGATE public.good_agg(int) (SFUNC = int4pl, STYPE = int);",
            &mut s_agg_ok,
        )
        .unwrap();
    assert!(
        !v_agg_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected valid aggregate to succeed, got: {v_agg_ok:?}"
    );

    // EX033: CREATE OPERATOR with missing FUNCTION
    let mut s_op = state.clone();
    let v_op = engine
        .analyze(
            "CREATE OPERATOR public.@@@ (LEFTARG = int, RIGHTARG = int, FUNCTION = public.no_such_fn);",
            &mut s_op,
        )
        .unwrap();
    assert!(
        v_op.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected EX033 conflict, got: {v_op:?}"
    );

    // EX035: DROP FUNCTION backing an operator without CASCADE
    let mut s_op_drop = state.clone();
    let v_op_drop = engine
        .analyze(
            "CREATE FUNCTION public.op_add(int, int) RETURNS int LANGUAGE sql AS $$ SELECT $1 + $2 $$;
             CREATE OPERATOR public.@@@ (LEFTARG = int, RIGHTARG = int, FUNCTION = public.op_add);
             DROP FUNCTION public.op_add(int, int);",
            &mut s_op_drop,
        )
        .unwrap();
    assert!(
        v_op_drop.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected EX035 conflict without CASCADE, got: {v_op_drop:?}"
    );

    // DROP FUNCTION ... CASCADE succeeds and removes the dependent operator.
    let mut s_op_cascade = state.clone();
    let v_op_cascade = engine
        .analyze(
            "CREATE FUNCTION public.op_add(int, int) RETURNS int LANGUAGE sql AS $$ SELECT $1 + $2 $$;
             CREATE OPERATOR public.@@@ (LEFTARG = int, RIGHTARG = int, FUNCTION = public.op_add);
             DROP FUNCTION public.op_add(int, int) CASCADE;",
            &mut s_op_cascade,
        )
        .unwrap();
    assert!(
        !v_op_cascade.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected DROP FUNCTION CASCADE to succeed, got: {v_op_cascade:?}"
    );

    // EX058: VARIADIC parameter must be an array
    let mut s_var = state.clone();
    let v_var = engine
        .analyze(
            "CREATE FUNCTION public.bad_var(VARIADIC x int) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;",
            &mut s_var,
        )
        .unwrap();
    assert!(
        v_var.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected EX058 conflict, got: {v_var:?}"
    );

    let v_var_ok = engine
        .analyze(
            "CREATE FUNCTION public.good_var(VARIADIC x int[]) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_var_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected VARIADIC int[] to succeed, got: {v_var_ok:?}"
    );
}

#[test]
fn view_filter_on_scalar_function_and_trigger_constraint_when_validation() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    let setup = engine
        .analyze(
            "CREATE TABLE public.orders (id bigint, amount numeric);
             CREATE FUNCTION public.compute_tax(numeric) RETURNS numeric LANGUAGE sql AS $$ SELECT $1 * 0.1 $$;
             CREATE FUNCTION public.trg_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;",
            &mut state,
        )
        .unwrap();
    assert!(
        !setup.iter().any(|v| v.rule_id == "chain-conflict"),
        "{setup:?}"
    );

    for sql in [
        // VW017
        "CREATE VIEW public.v_bad_filter AS SELECT public.compute_tax(amount) FILTER (WHERE amount > 0) FROM public.orders;",
        // VW037
        "CREATE TRIGGER t_del_new AFTER DELETE ON public.orders FOR EACH ROW WHEN (NEW.amount > 0) EXECUTE FUNCTION public.trg_fn();",
        // VW038
        "CREATE TRIGGER t_ins_old AFTER INSERT ON public.orders FOR EACH ROW WHEN (OLD.amount > 0) EXECUTE FUNCTION public.trg_fn();",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }

    // VW033 & VW034 are rejected directly at parse time by squawk-syntax >= 2.75.0.
    for sql in [
        "CREATE CONSTRAINT TRIGGER t_before BEFORE INSERT ON public.orders FOR EACH ROW EXECUTE FUNCTION public.trg_fn();",
        "CREATE CONSTRAINT TRIGGER t_stmt AFTER INSERT ON public.orders FOR EACH STATEMENT EXECUTE FUNCTION public.trg_fn();",
    ] {
        let mut s = state.clone();
        assert!(
            engine.analyze(sql, &mut s).is_err(),
            "expected parse error for `{sql}`"
        );
    }

    // Valid CONSTRAINT trigger and valid WHEN clauses succeed.
    for sql in [
        "CREATE CONSTRAINT TRIGGER t_ok AFTER INSERT ON public.orders FOR EACH ROW EXECUTE FUNCTION public.trg_fn();",
        "CREATE TRIGGER t_upd_ok AFTER UPDATE ON public.orders FOR EACH ROW WHEN (OLD.amount IS DISTINCT FROM NEW.amount) EXECUTE FUNCTION public.trg_fn();",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected success for `{sql}`, got: {v:?}"
        );
    }
}

#[test]
fn sequence_duplicate_option_enum_label_length_and_role_connection_limit() {
    let engine = setup_engine();
    let long_label = "a".repeat(64);
    let ok_label = "a".repeat(63);

    for sql in [
        // IX030
        "CREATE SEQUENCE public.dup_seq INCREMENT 1 INCREMENT 2;".to_string(),
        // IX039
        format!("CREATE TYPE public.too_long_enum AS ENUM ('{long_label}');"),
        // RL003
        "CREATE ROLE bad_conn_role CONNECTION LIMIT -2;".to_string(),
    ] {
        let mut s = AnalysisState::new(synced_pg_cache(180_000));
        let v = engine.analyze(&sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }

    // Valid 63-byte enum label and CONNECTION LIMIT -1 succeed.
    for sql in [
        format!("CREATE TYPE public.ok_enum AS ENUM ('{ok_label}');"),
        "CREATE ROLE ok_conn_role CONNECTION LIMIT -1;".to_string(),
    ] {
        let mut s = AnalysisState::new(synced_pg_cache(180_000));
        let v = engine.analyze(&sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected success for `{sql}`, got: {v:?}"
        );
    }
}

#[test]
fn publication_row_filter_subquery_and_invalid_publish_option() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    engine
        .analyze(
            "CREATE TABLE public.orders (id bigint PRIMARY KEY, status text);
             CREATE TABLE public.other (id bigint PRIMARY KEY);",
            &mut state,
        )
        .unwrap();

    for sql in [
        // RL061
        "CREATE PUBLICATION p_subq FOR TABLE public.orders WHERE (id IN (SELECT id FROM public.other));",
        // RL063
        "CREATE PUBLICATION p_bogus FOR TABLE public.orders WITH (publish = 'bogus');",
        "CREATE PUBLICATION p_bad_param FOR TABLE public.orders WITH (nonexistent_param = true);",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }

    // Valid publication options succeed.
    let v_ok = engine
        .analyze(
            "CREATE PUBLICATION p_ok FOR TABLE public.orders WHERE (status = 'open') WITH (publish = 'insert, update');",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected valid publication to succeed, got: {v_ok:?}"
    );
}

#[test]
fn copy_on_error_reject_limit_and_vacuum_options_validation() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    engine
        .analyze(
            "CREATE TABLE public.items (id bigint, label text);",
            &mut state,
        )
        .unwrap();

    for sql in [
        // DM046
        "COPY public.items FROM STDIN WITH (ON_ERROR bogus);",
        // DM047
        "COPY public.items FROM STDIN WITH (ON_ERROR ignore, REJECT_LIMIT 0);",
        // DM048
        "COPY public.items FROM STDIN WITH (REJECT_LIMIT 5);",
        // DM033
        "VACUUM (ONLY_DATABASE_STATS) public.items;",
        // DM034
        "VACUUM (BOGUS_OPT) public.items;",
        // DM035
        "VACUUM public.no_such_table;",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }

    // Valid COPY ON_ERROR ignore + REJECT_LIMIT 10 and valid VACUUM succeed.
    for sql in [
        "COPY public.items FROM STDIN WITH (ON_ERROR ignore, REJECT_LIMIT 10);",
        "VACUUM (ONLY_DATABASE_STATS);",
        "VACUUM (ANALYZE) public.items;",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected success for `{sql}`, got: {v:?}"
        );
    }
}

#[test]
fn comment_on_missing_constraint_function_matview_ext_drop_plpgsql_and_transform_type() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    engine
        .analyze(
            "CREATE TABLE public.orders (id bigint PRIMARY KEY);
             CREATE MATERIALIZED VIEW public.mv_orders AS SELECT id FROM public.orders;
             CREATE FUNCTION public.real_fn(int) RETURNS int LANGUAGE sql AS $$ SELECT $1 $$;",
            &mut state,
        )
        .unwrap();

    for sql in [
        // DM062
        "COMMENT ON CONSTRAINT no_such_c ON public.orders IS 'hi';",
        // DM064
        "COMMENT ON FUNCTION public.no_such_fn(int) IS 'hi';",
        // VW024
        "ALTER MATERIALIZED VIEW public.mv_orders DEPENDS ON EXTENSION no_such_ext;",
        // EX031
        "DROP LANGUAGE plpgsql;",
        // EX066
        "CREATE TRANSFORM FOR public.no_such_type LANGUAGE sql (FROM SQL WITH FUNCTION public.real_fn(internal), TO SQL WITH FUNCTION public.real_fn(internal));",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected chain-conflict for `{sql}`, got: {v:?}"
        );
    }

    // Valid COMMENT ON existing constraint and function succeed.
    for sql in [
        "COMMENT ON CONSTRAINT orders_pkey ON public.orders IS 'pk';",
        "COMMENT ON FUNCTION public.real_fn(int) IS 'ok';",
    ] {
        let mut s = state.clone();
        let v = engine.analyze(sql, &mut s).unwrap();
        assert!(
            !v.iter().any(|x| x.rule_id == "chain-conflict"),
            "expected success for `{sql}`, got: {v:?}"
        );
    }
}

#[test]
fn search_path_operator_dep_comment_on_function_and_dropped_plpgsql_extension() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    engine
        .analyze(
            "CREATE SCHEMA app;
             CREATE FUNCTION app.op_add(int, int) RETURNS int LANGUAGE sql IMMUTABLE AS $$ SELECT $1 + $2 $$;
             SET search_path = public, app;
             CREATE OPERATOR public.+@ (LEFTARG = int, RIGHTARG = int, FUNCTION = op_add);",
            &mut state,
        )
        .unwrap();

    // Unqualified COMMENT ON FUNCTION must resolve through search_path (app) without conflict.
    let mut s_comment = state.clone();
    let v_comment = engine
        .analyze(
            "COMMENT ON FUNCTION op_add(int, int) IS 'ok';",
            &mut s_comment,
        )
        .unwrap();
    assert!(
        !v_comment.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected unqualified COMMENT ON FUNCTION to resolve via search_path, got: {v_comment:?}"
    );

    // Dropping the backing function in `app` without CASCADE must conflict.
    let mut s_drop = state.clone();
    let v_drop = engine
        .analyze("DROP FUNCTION app.op_add(int, int);", &mut s_drop)
        .unwrap();
    assert!(
        v_drop.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected DROP FUNCTION backing operator in secondary search_path schema to conflict, got: {v_drop:?}"
    );

    // After DROP EXTENSION plpgsql, DROP LANGUAGE IF EXISTS plpgsql must not falsely report extension requirement.
    let mut s_lang = AnalysisState::new(synced_pg_cache(180_000));
    let v_lang = engine
        .analyze(
            "CREATE EXTENSION IF NOT EXISTS plpgsql;
             DROP EXTENSION plpgsql CASCADE;
             DROP LANGUAGE IF EXISTS plpgsql;",
            &mut s_lang,
        )
        .unwrap();
    assert!(
        !v_lang.iter().any(|x| x.rule_id == "chain-conflict"),
        "expected DROP LANGUAGE IF EXISTS plpgsql after DROP EXTENSION plpgsql to succeed, got: {v_lang:?}"
    );
}

#[test]
fn same_file_create_collation_is_visible_to_create_table_and_1600_column_limit_conflicts() {
    let engine = setup_engine();

    // Case 71: schema-qualified collation created earlier in the same migration must resolve in CREATE TABLE ... COLLATE.
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    let v_coll = engine
        .analyze(
            "CREATE COLLATION public.nd_ci (provider = icu, locale = 'und-u-ks-level1', deterministic = false);
             CREATE TABLE public.nd_parent (k text COLLATE public.nd_ci PRIMARY KEY);
             CREATE TABLE public.nd_child (k text COLLATE public.nd_ci REFERENCES public.nd_parent(k));",
            &mut state,
        )
        .unwrap();
    assert!(
        !v_coll.iter().any(|x| x.rule_id == "chain-conflict"),
        "same-migration CREATE COLLATION must be visible to CREATE TABLE COLLATE: {v_coll:?}"
    );

    // Case 62: CREATE TABLE with >1600 columns must emit chain-conflict (54011); 1600 columns succeeds.
    let cols_1600: String = (1..=1600)
        .map(|i| format!("c{i} int"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut s_ok = AnalysisState::new(synced_pg_cache(180_000));
    let v_1600 = engine
        .analyze(
            &format!("CREATE TABLE public.max_cols ({cols_1600});"),
            &mut s_ok,
        )
        .unwrap();
    assert!(
        !v_1600.iter().any(|x| x.rule_id == "chain-conflict"),
        "1600-column table must be accepted: {v_1600:?}"
    );
    let v_add_1601 = engine
        .analyze(
            "ALTER TABLE public.max_cols ADD COLUMN c1601 int;",
            &mut s_ok,
        )
        .unwrap();
    assert!(
        v_add_1601.iter().any(|x| x.rule_id == "chain-conflict"),
        "adding a 1601st column must emit chain-conflict: {v_add_1601:?}"
    );

    let cols_1601 = format!("{cols_1600}, c1601 int");
    let mut s_too_many = AnalysisState::new(synced_pg_cache(180_000));
    let v_1601 = engine
        .analyze(
            &format!("CREATE TABLE public.too_many_cols ({cols_1601});"),
            &mut s_too_many,
        )
        .unwrap();
    assert!(
        v_1601.iter().any(|x| x.rule_id == "chain-conflict"),
        "1601-column CREATE TABLE must emit chain-conflict: {v_1601:?}"
    );
}

#[test]
fn pg17_18_copy_binary_ignore_exclude_not_enforced_without_overlaps_and_virtual_restrictions() {
    let engine = setup_engine();

    // 1. COPY FROM (FORMAT binary, ON_ERROR ignore) rejects; ON_ERROR stop succeeds.
    {
        let mut state = AnalysisState::new(synced_pg_cache(180_000));
        engine
            .analyze("CREATE TABLE public.copy_bin (id int);", &mut state)
            .unwrap();
        for bad_sql in [
            "COPY public.copy_bin FROM STDIN WITH (FORMAT binary, ON_ERROR ignore);",
            "COPY public.copy_bin FROM STDIN (FORMAT 'binary', ON_ERROR 'ignore');",
        ] {
            let mut s = state.clone();
            let v = engine.analyze(bad_sql, &mut s).unwrap();
            assert!(
                v.iter().any(|x| x.rule_id == "chain-conflict"),
                "expected chain-conflict for `{bad_sql}`, got: {v:?}"
            );
        }
        let mut s_ok = state.clone();
        let v_ok = engine
            .analyze(
                "COPY public.copy_bin FROM STDIN WITH (FORMAT binary, ON_ERROR stop);",
                &mut s_ok,
            )
            .unwrap();
        assert!(
            !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
            "COPY BINARY with ON_ERROR stop should succeed: {v_ok:?}"
        );
    }

    // 2. EXCLUDE ... NOT ENFORCED rejects in CREATE TABLE and ALTER TABLE (parse-time or conflict).
    {
        let mut state = AnalysisState::new(synced_pg_cache(180_000));
        let r_create = engine.analyze(
            "CREATE TABLE public.excl_ne (a int, EXCLUDE USING gist (a WITH =) NOT ENFORCED);",
            &mut state,
        );
        assert!(
            r_create.is_err()
                || r_create
                    .as_ref()
                    .is_ok_and(|v| v.iter().any(|x| x.rule_id == "chain-conflict")),
            "CREATE TABLE EXCLUDE NOT ENFORCED must be rejected: {r_create:?}"
        );

        let mut state2 = AnalysisState::new(synced_pg_cache(180_000));
        engine
            .analyze("CREATE TABLE public.excl_base (a int);", &mut state2)
            .unwrap();
        let r_alter = engine.analyze(
            "ALTER TABLE public.excl_base ADD EXCLUDE USING gist (a WITH =) NOT ENFORCED;",
            &mut state2,
        );
        assert!(
            r_alter.is_err()
                || r_alter
                    .as_ref()
                    .is_ok_and(|v| v.iter().any(|x| x.rule_id == "chain-conflict")),
            "ALTER TABLE ADD EXCLUDE NOT ENFORCED must be rejected: {r_alter:?}"
        );
    }

    // 3. WITHOUT OVERLAPS requires a range or multirange column as the last key column.
    {
        let mut base = AnalysisState::new(synced_pg_cache(180_000));
        engine
            .analyze(
                "CREATE TYPE public.custom_int_range AS RANGE (subtype = int4);
                 CREATE TABLE public.wo_alter (id int, val int, period daterange);",
                &mut base,
            )
            .unwrap();

        for bad_sql in [
            "CREATE TABLE public.wo_pk_int (id int, val int, PRIMARY KEY (id, val WITHOUT OVERLAPS));",
            "CREATE TABLE public.wo_pk_txt (id int, val text, PRIMARY KEY (id, val WITHOUT OVERLAPS));",
            "CREATE TABLE public.wo_uq_int (id int, val int, UNIQUE (id, val WITHOUT OVERLAPS));",
            "ALTER TABLE public.wo_alter ADD PRIMARY KEY (id, val WITHOUT OVERLAPS);",
            "ALTER TABLE public.wo_alter ADD UNIQUE (id, val WITHOUT OVERLAPS);",
        ] {
            let mut s = base.clone();
            let v = engine.analyze(bad_sql, &mut s).unwrap();
            assert!(
                v.iter().any(|x| x.rule_id == "chain-conflict"),
                "expected chain-conflict for non-range WITHOUT OVERLAPS `{bad_sql}`, got: {v:?}"
            );
        }

        for good_sql in [
            "CREATE TABLE public.wo_ok_date (id int, period daterange, PRIMARY KEY (id, period WITHOUT OVERLAPS));",
            "CREATE TABLE public.wo_ok_multi (id int, period tstzmultirange, UNIQUE (id, period WITHOUT OVERLAPS));",
            "CREATE TABLE public.wo_ok_custom (id int, period public.custom_int_range, PRIMARY KEY (id, period WITHOUT OVERLAPS));",
            "ALTER TABLE public.wo_alter ADD PRIMARY KEY (id, period WITHOUT OVERLAPS);",
        ] {
            let mut s = base.clone();
            let v = engine.analyze(good_sql, &mut s).unwrap();
            assert!(
                !v.iter().any(|x| x.rule_id == "chain-conflict"),
                "range/multirange WITHOUT OVERLAPS should succeed `{good_sql}`, got: {v:?}"
            );
        }
    }

    // 4. VIRTUAL generated column restrictions in PG 18 (domain type, PK, UNIQUE, FK).
    {
        let mut base = AnalysisState::new(synced_pg_cache(180_000));
        engine
            .analyze(
                "CREATE DOMAIN public.pos_int AS int CHECK (VALUE > 0);
                 CREATE TABLE public.ref_parent (id int PRIMARY KEY);
                 CREATE TABLE public.v_alter_base (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL);",
                &mut base,
            )
            .unwrap();

        for bad_sql in [
            "CREATE TABLE public.v_dom (a int, v public.pos_int GENERATED ALWAYS AS (a + 1) VIRTUAL);",
            "ALTER TABLE public.v_alter_base ADD COLUMN vd public.pos_int GENERATED ALWAYS AS (a + 2) VIRTUAL;",
            "CREATE TABLE public.v_pk_inline (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL PRIMARY KEY);",
            "CREATE TABLE public.v_pk_tbl (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL, PRIMARY KEY (v));",
            "CREATE TABLE public.v_uq_inline (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL UNIQUE);",
            "CREATE TABLE public.v_uq_tbl (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL, UNIQUE (v));",
            "ALTER TABLE public.v_alter_base ADD PRIMARY KEY (v);",
            "ALTER TABLE public.v_alter_base ADD UNIQUE (v);",
            "CREATE TABLE public.v_fk_inline (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL REFERENCES public.ref_parent(id));",
            "CREATE TABLE public.v_fk_tbl (a int, v int GENERATED ALWAYS AS (a + 1) VIRTUAL, FOREIGN KEY (v) REFERENCES public.ref_parent(id));",
            "ALTER TABLE public.v_alter_base ADD FOREIGN KEY (v) REFERENCES public.ref_parent(id);",
            "ALTER TABLE public.ref_parent ADD FOREIGN KEY (id) REFERENCES public.v_alter_base(v);",
        ] {
            let mut s = base.clone();
            let v = engine.analyze(bad_sql, &mut s).unwrap();
            assert!(
                v.iter().any(|x| x.rule_id == "chain-conflict"),
                "expected chain-conflict for PG 18 VIRTUAL restriction `{bad_sql}`, got: {v:?}"
            );
        }

        // Positive control: STORED generated columns still support domain, PK, UNIQUE, and FK.
        let mut s_ok = base.clone();
        let v_ok = engine
            .analyze(
                "CREATE TABLE public.s_ok (
                    a int,
                    sd public.pos_int GENERATED ALWAYS AS (a + 1) STORED,
                    sp int GENERATED ALWAYS AS (a + 2) STORED PRIMARY KEY,
                    su int GENERATED ALWAYS AS (a + 3) STORED UNIQUE,
                    sf int GENERATED ALWAYS AS (a + 4) STORED REFERENCES public.ref_parent(id)
                );",
                &mut s_ok,
            )
            .unwrap();
        assert!(
            !v_ok.iter().any(|x| x.rule_id == "chain-conflict"),
            "STORED generated columns with domain/PK/UNIQUE/FK should succeed: {v_ok:?}"
        );
    }
}

#[test]
fn alter_constraint_validates_deferrable_initially_deferred_and_not_null_inherit() {
    let engine = setup_engine();

    // Non-FK constraint rejects NOT DEFERRABLE / INITIALLY DEFERRED.
    let mut s_chk = AnalysisState::new(synced_pg_cache(180_000));
    let v_chk = engine
        .analyze(
            "CREATE TABLE public.t (id int, CONSTRAINT t_pos CHECK (id > 0));
             ALTER TABLE public.t ALTER CONSTRAINT t_pos NOT DEFERRABLE INITIALLY IMMEDIATE;",
            &mut s_chk,
        )
        .unwrap();
    assert!(
        v_chk.iter().any(|v| v.rule_id == "chain-conflict"),
        "ALTER CONSTRAINT NOT DEFERRABLE on CHECK must fail: {v_chk:?}"
    );

    // PG 17 rejects ALTER CONSTRAINT ... NO INHERIT on NOT NULL.
    let mut s_pg17 = AnalysisState::new(synced_pg_cache(170_000));
    let v_pg17 = engine
        .analyze(
            "CREATE TABLE public.t (id int, CONSTRAINT t_id_nn NOT NULL id);
             ALTER TABLE public.t ALTER CONSTRAINT t_id_nn NO INHERIT;",
            &mut s_pg17,
        )
        .unwrap();
    assert!(
        v_pg17.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 17 must reject ALTER CONSTRAINT NO INHERIT: {v_pg17:?}"
    );

    // PG 18 accepts ALTER CONSTRAINT ... NO INHERIT on NOT NULL, rejects on CHECK.
    let mut s_pg18 = AnalysisState::new(synced_pg_cache(180_000));
    let v_pg18_ok = engine
        .analyze(
            "CREATE TABLE public.t (id int, CONSTRAINT t_id_nn NOT NULL id);
             ALTER TABLE public.t ALTER CONSTRAINT t_id_nn NO INHERIT;",
            &mut s_pg18,
        )
        .unwrap();
    assert!(
        !v_pg18_ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 must accept ALTER CONSTRAINT NO INHERIT on NOT NULL: {v_pg18_ok:?}"
    );

    let mut s_pg18_bad = AnalysisState::new(synced_pg_cache(180_000));
    let v_pg18_bad = engine
        .analyze(
            "CREATE TABLE public.t (id int, CONSTRAINT t_pos CHECK (id > 0));
             ALTER TABLE public.t ALTER CONSTRAINT t_pos NO INHERIT;",
            &mut s_pg18_bad,
        )
        .unwrap();
    assert!(
        v_pg18_bad.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 must reject ALTER CONSTRAINT NO INHERIT on CHECK: {v_pg18_bad:?}"
    );
}

#[test]
fn dml_returning_with_old_new_aliases_resolve_target_columns() {
    let engine = setup_engine();
    let mut state = AnalysisState::new(synced_pg_cache(180_000));
    let ok = engine
        .analyze(
            "CREATE TABLE public.items (id int PRIMARY KEY, price int);
             UPDATE public.items SET price = price + 1
             RETURNING WITH (OLD AS prev, NEW AS curr) prev.price, curr.price;",
            &mut state,
        )
        .unwrap();
    assert!(
        !ok.iter().any(|v| v.rule_id == "chain-conflict"),
        "Valid RETURNING WITH (OLD/NEW) alias column refs should succeed: {ok:?}"
    );

    let mut state_bad = AnalysisState::new(synced_pg_cache(180_000));
    let bad = engine
        .analyze(
            "CREATE TABLE public.items (id int PRIMARY KEY, price int);
             UPDATE public.items SET price = price + 1
             RETURNING WITH (OLD AS prev, NEW AS curr) prev.nonexistent_col;",
            &mut state_bad,
        )
        .unwrap();
    assert!(
        bad.iter().any(|v| v.rule_id == "chain-conflict"),
        "Missing column via RETURNING OLD alias must trigger chain-conflict: {bad:?}"
    );
}

#[test]
fn add_not_null_constraint_uses_validated_check_fast_path_under_selective_pre_state() {
    let engine = setup_engine();
    let mut cache = crate::common::cache_with_table("public", "events", Some(500_000));
    cache.pg_version_num = Some(180_000);
    let tid = ObjectId::new("public", "events");
    let rel = cache.relations.get_mut(&tid).expect("events relation");
    rel.columns.push(
        safe_migrate::_internal::model::column::Column::migration_created(
            "id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ),
    );
    rel.columns.push(
        safe_migrate::_internal::model::column::Column::migration_created(
            "payload".to_string(),
            Some("text".to_string()),
            true,
            None,
        ),
    );

    // With a pre-existing validated CHECK (payload IS NOT NULL), PG 18 ADD CONSTRAINT NOT NULL
    // takes the fast path without emitting a full-table scan violation.
    let mut state_with_check = AnalysisState::new(cache.clone());
    engine
        .analyze(
            "ALTER TABLE public.events ADD CONSTRAINT events_payload_chk CHECK (payload IS NOT NULL);",
            &mut state_with_check,
        )
        .unwrap();
    let v_fast = engine
        .analyze(
            "ALTER TABLE public.events ADD CONSTRAINT events_payload_nn NOT NULL payload;",
            &mut state_with_check,
        )
        .unwrap();
    assert!(
        !v_fast.iter().any(|v| v.rule_id == "chain-conflict"),
        "PG 18 ADD NOT NULL constraint should succeed: {v_fast:?}"
    );
    assert!(
        !v_fast.iter().any(|v| {
            v.rule_id == "blocking-constraint" && v.reason.contains("Synchronous SET NOT NULL")
        }),
        "validated CHECK (payload IS NOT NULL) must trigger PG 18 NOT NULL fast path: {v_fast:?}"
    );

    // Without the validated CHECK constraint, ADD CONSTRAINT ... NOT NULL must flag the scan.
    let mut state_no_check = AnalysisState::new(cache);
    let v_slow = engine
        .analyze(
            "ALTER TABLE public.events ADD CONSTRAINT events_payload_nn NOT NULL payload;",
            &mut state_no_check,
        )
        .unwrap();
    assert!(
        v_slow.iter().any(|v| {
            v.rule_id == "blocking-constraint" && v.reason.contains("Synchronous SET NOT NULL")
        }),
        "without validated CHECK, ADD CONSTRAINT NOT NULL must flag full table scan: {v_slow:?}"
    );
}
