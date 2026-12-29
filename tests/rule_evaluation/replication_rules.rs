//! Logical replication rule evaluation tests.

use safe_migrate::_internal::analysis::facts::{
    AttributeFact, ConnectionTarget, PublicationObjectFact, PublicationRowFilter, PublicationScope,
};
use safe_migrate::_internal::analysis::state::{AnalysisState, Confidence};
use safe_migrate::_internal::ast::identifiers::{Ident, ObjectId, QualifiedName};
use safe_migrate::_internal::db::cache::{
    CAPABILITY_LOGICAL_SLOTS, CAPABILITY_PUB_REL_COLUMNS, CAPABILITY_SERVER_TIMEZONE, DbCache,
    IndexCache, InheritanceCache, LogicalReplicationSlotCache,
};
use safe_migrate::_internal::engine::engine::SafeMigrateEngine;
use safe_migrate::_internal::model::column::Column;
use safe_migrate::_internal::model::constraint::{ConstraintKind, ConstraintState};
use safe_migrate::_internal::model::index::{IndexDefinition, IndexKey};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::replication::{PublicationState, SubscriptionState};
use safe_migrate::_internal::report::violations::ViolationTier;
use safe_migrate::api::config::Config;

fn qname(schema: Option<&str>, name: &str) -> QualifiedName {
    QualifiedName {
        schema: schema.map(|s| Ident::new(s, false)),
        name: Ident::new(name, false),
    }
}

fn base_v12_4_cache() -> DbCache {
    let mut cache = DbCache::new();
    cache.pg_version_num = Some(170_000);
    cache.search_path = vec!["public".to_string()];
    cache.capability_bits =
        CAPABILITY_PUB_REL_COLUMNS | CAPABILITY_LOGICAL_SLOTS | CAPABILITY_SERVER_TIMEZONE;
    cache
}

fn make_table(schema: &str, name: &str, cols: &[(&str, &str)], rows: u64) -> RelationState {
    let mut rel = RelationState::new(
        ObjectId::new(schema, name),
        ObjectId::new("", "postgres"),
        0,
        Some(rows),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns = cols
        .iter()
        .map(|(cname, ty)| {
            Column::migration_created((*cname).to_string(), Some((*ty).to_string()), true, None)
        })
        .collect();
    rel
}

fn make_index(schema: &str, idx_name: &str, table_name: &str, cols: &[&str]) -> IndexCache {
    IndexCache {
        index_id: ObjectId::new(schema, idx_name),
        table_id: ObjectId::new(schema, table_name),
        definition: IndexDefinition::new(cols.iter().map(|c| IndexKey::column(*c)).collect()),
        dependency_columns: cols.iter().map(|c| (*c).to_string()).collect(),
        dependency_columns_known: true,
        is_immediate: true,
    }
}

#[test]
fn e2e_publication_missing_replica_identity_and_partition_inheritance() {
    let mut cache = base_v12_4_cache();
    let mut parent = make_table(
        "public",
        "events",
        &[("id", "bigint"), ("payload", "text")],
        100,
    );
    parent.partition_type = Some("range".to_string());
    let child = make_table(
        "public",
        "events_2026",
        &[("id", "bigint"), ("payload", "text")],
        100,
    );
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    cache.inheritances.push(InheritanceCache {
        parent: ObjectId::new("public", "events"),
        child: ObjectId::new("public", "events_2026"),
        sequence: 1,
        is_partition: true,
        detach_pending: false,
    });
    cache.publications.insert(
        "pub_events".to_string(),
        PublicationState {
            name: "pub_events".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "events"),
                only: false,
                include_partitions: true,
                columns: None,
                row_filter: None,
            }]),
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );

    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "UPDATE public.events_2026 SET payload = 'x' WHERE id = 1;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "publication-missing-replica-identity"
                && v.tier == ViolationTier::Tier1),
        "expected publication-missing-replica-identity on child partition, got: {violations:?}"
    );

    // With REPLICA IDENTITY FULL, the violation disappears
    let mut cache_full = base_v12_4_cache();
    let mut t = make_table("public", "t_full", &[("id", "bigint"), ("v", "text")], 10);
    t.replica_identity = Some("FULL".to_string());
    cache_full.relations.insert(t.id.clone(), t);
    cache_full.publications.insert(
        "pub_all".to_string(),
        PublicationState {
            name: "pub_all".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let mut state_full = AnalysisState::new(cache_full);
    let v_full = engine
        .analyze(
            "UPDATE public.t_full SET v = 'ok' WHERE id = 1;",
            &mut state_full,
        )
        .unwrap();
    assert!(
        !v_full
            .iter()
            .any(|v| v.rule_id == "publication-missing-replica-identity"),
        "did not expect violation with FULL replica identity: {v_full:?}"
    );
}

#[test]
fn e2e_current_schema_shorthand_respects_search_path() {
    let mut cache = base_v12_4_cache();
    cache.schemas.insert(
        "analytics".to_string(),
        safe_migrate::_internal::model::schema::SchemaState {
            name: "analytics".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 1,
        },
    );
    cache.search_path = vec!["analytics".to_string()];
    let t = make_table(
        "analytics",
        "clicks",
        &[("id", "bigint"), ("v", "text")],
        10,
    );
    cache.relations.insert(t.id.clone(), t);
    cache.publications.insert(
        "pub_cur".to_string(),
        PublicationState {
            name: "pub_cur".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::CurrentSchemaShorthand]),
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "UPDATE analytics.clicks SET v = 'y' WHERE id = 1;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "publication-missing-replica-identity"),
        "expected CurrentSchemaShorthand to match analytics schema: {violations:?}"
    );
}

#[test]
fn e2e_ban_replica_identity_downgrade_and_drop_index_schema_isolation() {
    let mut cache = base_v12_4_cache();
    let mut t = make_table("public", "orders", &[("id", "bigint")], 100);
    t.replica_identity = Some("USING INDEX orders_id_uidx".to_string());
    cache.relations.insert(t.id.clone(), t);
    cache
        .indexes
        .push(make_index("public", "orders_id_uidx", "orders", &["id"]));
    let other_t = make_table("archive", "orders", &[("id", "bigint")], 100);
    cache.relations.insert(other_t.id.clone(), other_t);
    cache
        .indexes
        .push(make_index("archive", "orders_id_uidx", "orders", &["id"]));
    cache.publications.insert(
        "pub_orders".to_string(),
        PublicationState {
            name: "pub_orders".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );

    let engine = SafeMigrateEngine::new(Config::default());

    // Dropping archive.orders_id_uidx must NOT flag public.orders
    let mut state_other = AnalysisState::new(cache.clone());
    let v_other = engine
        .analyze("DROP INDEX archive.orders_id_uidx;", &mut state_other)
        .unwrap();
    assert!(
        !v_other
            .iter()
            .any(|v| v.rule_id == "ban-replica-identity-downgrade"),
        "archive index drop should not flag public.orders: {v_other:?}"
    );

    // Dropping public.orders_id_uidx MUST flag public.orders
    let mut state_pub = AnalysisState::new(cache.clone());
    let v_pub = engine
        .analyze("DROP INDEX public.orders_id_uidx;", &mut state_pub)
        .unwrap();
    assert!(
        v_pub.iter().any(
            |v| v.rule_id == "ban-replica-identity-downgrade" && v.tier == ViolationTier::Tier1
        ),
        "expected ban-replica-identity-downgrade on DropIndex: {v_pub:?}"
    );

    // REPLICA IDENTITY NOTHING MUST flag
    let mut state_nothing = AnalysisState::new(cache);
    let v_nothing = engine
        .analyze(
            "ALTER TABLE public.orders REPLICA IDENTITY NOTHING;",
            &mut state_nothing,
        )
        .unwrap();
    assert!(
        v_nothing
            .iter()
            .any(|v| v.rule_id == "ban-replica-identity-downgrade"),
        "expected ban-replica-identity-downgrade on NOTHING: {v_nothing:?}"
    );
}

#[test]
fn e2e_replicated_table_breaking_ddl_and_virtual_generated_skip() {
    let mut cache = base_v12_4_cache();
    cache.pg_version_num = Some(180_000);
    let t = make_table(
        "public",
        "users",
        &[("id", "bigint"), ("email", "text")],
        100,
    );
    cache.relations.insert(t.id.clone(), t);
    cache.publications.insert(
        "pub_users".to_string(),
        PublicationState {
            name: "pub_users".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());

    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze("ALTER TABLE public.users RENAME TO accounts;", &mut s1)
        .unwrap();
    assert!(
            v1.iter()
                .any(|v| v.rule_id == "replicated-table-breaking-ddl"
                    && v.tier == ViolationTier::Tier1),
            "{v1:?}"
        );

    let mut s2 = AnalysisState::new(cache.clone());
    let v2 = engine
        .analyze(
            "ALTER TABLE public.users ADD COLUMN org_id bigint NOT NULL;",
            &mut s2,
        )
        .unwrap();
    assert!(
            v2.iter()
                .any(|v| v.rule_id == "replicated-table-breaking-ddl"
                    && v.tier == ViolationTier::Tier3),
            "{v2:?}"
        );

    let mut s3 = AnalysisState::new(cache);
    let v3 = engine
            .analyze(
                "ALTER TABLE public.users ADD COLUMN id_double bigint GENERATED ALWAYS AS (id * 2) VIRTUAL;",
                &mut s3,
            )
            .unwrap();
    assert!(
        !v3.iter()
            .any(|v| v.rule_id == "replicated-table-breaking-ddl"),
        "PG 18 VIRTUAL generated column should not be flagged: {v3:?}"
    );
}

#[test]
fn e2e_publication_row_filter_eviction_and_v12_3_capability_degradation() {
    let mut cache = base_v12_4_cache();
    let t = make_table(
        "public",
        "orders",
        &[("id", "bigint"), ("status", "text")],
        100,
    );
    cache.relations.insert(t.id.clone(), t);
    cache.publications.insert(
        "pub_orders".to_string(),
        PublicationState {
            name: "pub_orders".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "orders"),
                only: false,
                include_partitions: true,
                columns: None,
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "status <> 'archived'".to_string(),
                )),
            }]),
            params: vec![],
            generation: 1,
            all_sequences: false,
        },
    );
    cache.publication_rel_columns.insert(
        ("pub_orders".to_string(), ObjectId::new("public", "orders")),
        ["status".to_string()].into_iter().collect(),
    );

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s_restrict = AnalysisState::new(cache.clone());
    let v_restrict = engine
        .analyze(
            "ALTER TABLE public.orders DROP COLUMN status;",
            &mut s_restrict,
        )
        .unwrap();
    assert!(
        v_restrict
            .iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction" && v.reason.contains("2BP01")),
        "{v_restrict:?}"
    );

    let mut s_cascade = AnalysisState::new(cache.clone());
    let v_cascade = engine
        .analyze(
            "ALTER TABLE public.orders DROP COLUMN status CASCADE;",
            &mut s_cascade,
        )
        .unwrap();
    assert!(
            v_cascade
                .iter()
                .any(|v| v.rule_id == "publication-row-filter-eviction"
                    && v.reason.contains("CASCADE")),
            "{v_cascade:?}"
        );

    // V12.3 degraded cache (missing CAPABILITY_PUB_REL_COLUMNS)
    let mut v12_3_cache = cache;
    v12_3_cache.capability_bits &= !CAPABILITY_PUB_REL_COLUMNS;
    v12_3_cache.publication_rel_columns.clear();
    if let Some(PublicationScope::Explicit(objs)) = v12_3_cache
        .publications
        .get_mut("pub_orders")
        .map(|p| &mut p.scope)
        && let Some(PublicationObjectFact::Table { row_filter, .. }) = objs.get_mut(0)
    {
        *row_filter = None;
    }
    let mut s_degraded = AnalysisState::new(v12_3_cache);
    let _ = engine
        .analyze(
            "ALTER TABLE public.orders DROP COLUMN status;",
            &mut s_degraded,
        )
        .unwrap();
    assert!(
        s_degraded
            .not_evaluated()
            .iter()
            .any(|ne| ne.rule_id == "publication-row-filter-eviction"),
        "expected not_evaluated when CAPABILITY_PUB_REL_COLUMNS is absent: {:?}",
        s_degraded.not_evaluated()
    );
}

#[test]
fn e2e_replica_identity_column_mismatch_create_pub_and_alter_table() {
    let mut cache = base_v12_4_cache();
    let mut t = make_table(
        "public",
        "items",
        &[
            ("id", "bigint"),
            ("tenant_id", "bigint"),
            ("secret", "text"),
        ],
        100,
    );
    t.replica_identity = Some("DEFAULT".to_string());
    cache.relations.insert(t.id.clone(), t);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "items"),
        name: "items_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: Some(ObjectId::new("public", "items_pkey")),
    });
    cache.indexes.push(make_index(
        "public",
        "items_pkey",
        "items",
        &["id", "tenant_id"],
    ));
    if let Some(items_rel) = cache.relations.get_mut(&ObjectId::new("public", "items"))
        && let Some(secret_col) = items_rel.columns.iter_mut().find(|c| c.name == "secret")
    {
        secret_col.is_nullable = false;
    }
    let mut secret_idx = make_index("public", "items_secret_uidx", "items", &["secret"]);
    secret_idx.definition.unique = true;
    cache.indexes.push(secret_idx);

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze(
            "CREATE PUBLICATION pub_items FOR TABLE public.items (id) WHERE (secret <> '');",
            &mut s1,
        )
        .unwrap();
    let mismatch_count = v1
        .iter()
        .filter(|v| v.rule_id == "replica-identity-column-mismatch")
        .count();
    assert_eq!(
        mismatch_count, 2,
        "expected both col-list and row-filter mismatches: {v1:?}"
    );

    // Existing publication with column list (id, tenant_id); changing REPLICA IDENTITY to items_secret_uidx must flag
    cache.publications.insert(
        "pub_existing".to_string(),
        PublicationState {
            name: "pub_existing".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "items"),
                only: false,
                include_partitions: true,
                columns: Some(vec!["id".to_string(), "tenant_id".to_string()]),
                row_filter: None,
            }]),
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let mut s2 = AnalysisState::new(cache);
    let v2 = engine
        .analyze(
            "ALTER TABLE public.items REPLICA IDENTITY USING INDEX items_secret_uidx;",
            &mut s2,
        )
        .unwrap();
    assert!(
        !v2.iter().any(|v| v.rule_id == "chain-conflict"),
        "valid unique NOT NULL index must not chain-conflict: {v2:?}"
    );
    assert!(
        v2.iter()
            .any(|v| v.rule_id == "replica-identity-column-mismatch"),
        "expected mismatch when changing REPLICA IDENTITY on already-published table: {v2:?}"
    );
}

#[test]
fn e2e_unbounded_replica_identity_full_thresholds() {
    let mut cache = base_v12_4_cache();
    let big = make_table("public", "big_events", &[("id", "bigint")], 250_000);
    cache.relations.insert(big.id.clone(), big);
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER TABLE public.big_events REPLICA IDENTITY FULL;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "unbounded-replica-identity-full"
                && v.tier == ViolationTier::Tier1),
        "{violations:?}"
    );
}

#[test]
fn e2e_concurrent_subscription_in_transaction_and_uncoordinated_teardown() {
    let mut cache = base_v12_4_cache();
    cache.subscriptions.insert(
        "sub_downstream".to_string(),
        SubscriptionState {
            name: "sub_downstream".to_string(),
            owner: None,
            connection: ConnectionTarget::Literal(Some("host=upstream".to_string())),
            publications: vec!["pub_up".to_string()],
            params: None,
            enabled: true,
            slot_name: Some("sub_downstream".to_string()),
            generation: 1,
        },
    );
    cache.publications.insert(
        "pub_up".to_string(),
        PublicationState {
            name: "pub_up".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );
    cache
        .logical_replication_slots
        .push(LogicalReplicationSlotCache {
            slot_name: "cdc_slot".to_string(),
            plugin: "pgoutput".to_string(),
            slot_type: "logical".to_string(),
            database: Some("app".to_string()),
            temporary: false,
            active: true,
            restart_lsn: None,
            confirmed_flush_lsn: None,
        });

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze(
            "BEGIN; CREATE SUBSCRIPTION sub_new CONNECTION 'host=a' PUBLICATION p; ROLLBACK;",
            &mut s1,
        )
        .unwrap();
    assert!(
        v1.iter()
            .any(|v| v.rule_id == "concurrent-subscription-in-transaction"
                && v.tier == ViolationTier::Tier1),
        "{v1:?}"
    );

    let mut s2 = AnalysisState::new(cache.clone());
    let v2 = engine.analyze("DROP PUBLICATION pub_up;", &mut s2).unwrap();
    assert!(
        v2.iter()
            .any(|v| v.rule_id == "subscription-uncoordinated-teardown"
                && v.tier == ViolationTier::Tier2),
        "{v2:?}"
    );

    // Capability degradation when CAPABILITY_LOGICAL_SLOTS is missing and no local sub matches
    let mut v12_3_cache = cache;
    v12_3_cache.capability_bits &= !CAPABILITY_LOGICAL_SLOTS;
    v12_3_cache.logical_replication_slots.clear();
    v12_3_cache.subscriptions.clear();
    let mut s3 = AnalysisState::new(v12_3_cache);
    let _ = engine.analyze("DROP PUBLICATION pub_up;", &mut s3).unwrap();
    assert!(
        s3.not_evaluated()
            .iter()
            .any(|ne| ne.rule_id == "subscription-uncoordinated-teardown"),
        "expected not_evaluated when CAPABILITY_LOGICAL_SLOTS is absent: {:?}",
        s3.not_evaluated()
    );
}

#[test]
fn e2e_unreplicated_sequence_warning_pg17_vs_pg19() {
    let mut cache = base_v12_4_cache();
    let t = make_table("public", "invoices", &[("id", "bigint")], 100);
    cache.relations.insert(t.id.clone(), t);
    cache.publications.insert(
        "pub_inv".to_string(),
        PublicationState {
            name: "pub_inv".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());
    let mut s_pg17 = AnalysisState::new(cache.clone());
    let v17 = engine
        .analyze(
            "ALTER TABLE public.invoices ADD COLUMN seq_no bigserial;",
            &mut s_pg17,
        )
        .unwrap();
    assert!(
            v17.iter()
                .any(|v| v.rule_id == "unreplicated-sequence-warning"
                    && v.tier == ViolationTier::Tier2),
            "{v17:?}"
        );

    let mut pg19_no_seq_cache = cache.clone();
    pg19_no_seq_cache.pg_version_num = Some(190_000);
    let mut s_pg19_no_seq = AnalysisState::new(pg19_no_seq_cache);
    let v19_no_seq = engine
        .analyze(
            "ALTER TABLE public.invoices ADD COLUMN seq_no bigserial;",
            &mut s_pg19_no_seq,
        )
        .unwrap();
    assert!(
        v19_no_seq
            .iter()
            .any(|v| v.rule_id == "unreplicated-sequence-warning"),
        "PG 19+ publication without FOR ALL SEQUENCES must still warn: {v19_no_seq:?}"
    );

    let mut pg19_all_seq_cache = cache;
    pg19_all_seq_cache.pg_version_num = Some(190_000);
    pg19_all_seq_cache
        .publications
        .get_mut("pub_inv")
        .unwrap()
        .all_sequences = true;
    let mut s_pg19_all_seq = AnalysisState::new(pg19_all_seq_cache);
    let v19_all_seq = engine
        .analyze(
            "ALTER TABLE public.invoices ADD COLUMN seq_no bigserial;",
            &mut s_pg19_all_seq,
        )
        .unwrap();
    assert!(
        !v19_all_seq
            .iter()
            .any(|v| v.rule_id == "unreplicated-sequence-warning"),
        "PG 19+ publication with FOR ALL SEQUENCES replicates sequences and should not warn: {v19_all_seq:?}"
    );
}

#[test]
fn e2e_utc_timezone_avoids_false_type_change_rewrite() {
    let mut cache_utc = base_v12_4_cache();
    cache_utc.server_timezone_is_utc = Some(true);
    let t = make_table(
        "public",
        "logs",
        &[
            ("id", "bigint"),
            ("created_at", "timestamp without time zone"),
        ],
        200_000,
    );
    cache_utc.relations.insert(t.id.clone(), t);

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s_utc = AnalysisState::new(cache_utc.clone());
    let v_utc = engine
        .analyze(
            "ALTER TABLE public.logs ALTER COLUMN created_at TYPE timestamptz;",
            &mut s_utc,
        )
        .unwrap();
    assert!(
        !v_utc.iter().any(|v| v.rule_id == "type-change-rewrite"),
        "UTC baseline should not flag timestamp->timestamptz rewrite: {v_utc:?}"
    );
    assert_eq!(s_utc.local.confidence, Confidence::Exact);

    let mut cache_non_utc = cache_utc;
    cache_non_utc.server_timezone_is_utc = Some(false);
    let mut s_non_utc = AnalysisState::new(cache_non_utc);
    let v_non_utc = engine
        .analyze(
            "ALTER TABLE public.logs ALTER COLUMN created_at TYPE timestamptz;",
            &mut s_non_utc,
        )
        .unwrap();
    assert!(
        v_non_utc.iter().any(|v| v.rule_id == "type-change-rewrite"),
        "non-UTC baseline must flag timestamp->timestamptz rewrite: {v_non_utc:?}"
    );
}

#[test]
fn e2e_partitioned_parent_dml_missing_leaf_replica_identity() {
    let mut cache = base_v12_4_cache();
    let mut parent = make_table(
        "public",
        "logs_p",
        &[("id", "bigint"), ("msg", "text")],
        100,
    );
    parent.partition_type = Some("range".to_string());
    let child = make_table(
        "public",
        "logs_p_1",
        &[("id", "bigint"), ("msg", "text")],
        100,
    );
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    cache.inheritances.push(InheritanceCache {
        parent: ObjectId::new("public", "logs_p"),
        child: ObjectId::new("public", "logs_p_1"),
        sequence: 1,
        is_partition: true,
        detach_pending: false,
    });
    cache.publications.insert(
        "pub_logs".to_string(),
        PublicationState {
            name: "pub_logs".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "UPDATE public.logs_p SET msg = 'a' WHERE id = 1;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations.iter().any(|v| {
            v.rule_id == "publication-missing-replica-identity"
                && v.object_name == "public.logs_p_1"
        }),
        "expected leaf partition RI violation on parent UPDATE: {violations:?}"
    );
}

#[test]
fn e2e_ban_downgrade_unique_constraint_backing_replica_identity() {
    let mut cache = base_v12_4_cache();
    let mut t = make_table(
        "public",
        "accounts",
        &[("id", "bigint"), ("code", "text")],
        100,
    );
    t.replica_identity = Some("USING INDEX accounts_code_key".to_string());
    cache.relations.insert(t.id.clone(), t);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "accounts"),
        name: "accounts_code_key".to_string(),
        kind: ConstraintKind::Unique,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: Some(ObjectId::new("public", "accounts_code_key")),
    });
    cache.indexes.push(make_index(
        "public",
        "accounts_code_key",
        "accounts",
        &["code"],
    ));
    cache.publications.insert(
        "pub_acc".to_string(),
        PublicationState {
            name: "pub_acc".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER TABLE public.accounts DROP CONSTRAINT accounts_code_key;",
            &mut state,
        )
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "ban-replica-identity-downgrade"),
        "dropping UNIQUE constraint backing REPLICA IDENTITY USING INDEX must flag: {violations:?}"
    );
}

#[test]
fn e2e_replicated_nullable_add_column_and_unlogged_skip() {
    let mut cache = base_v12_4_cache();
    let perm = make_table("public", "users", &[("id", "bigint")], 100);
    let mut unlogged = make_table("public", "scratch", &[("id", "bigint")], 100);
    unlogged.persistence = Persistence::Unlogged;
    cache.relations.insert(perm.id.clone(), perm);
    cache.relations.insert(unlogged.id.clone(), unlogged);
    cache.publications.insert(
        "pub_all".to_string(),
        PublicationState {
            name: "pub_all".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert, update, delete".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());

    let mut s_perm = AnalysisState::new(cache.clone());
    let v_perm = engine
        .analyze("ALTER TABLE public.users ADD COLUMN bio text;", &mut s_perm)
        .unwrap();
    assert!(
        v_perm.iter().any(|v| {
            v.rule_id == "replicated-table-breaking-ddl" && v.tier == ViolationTier::Tier3
        }),
        "nullable ADD COLUMN on FOR ALL TABLES publication must flag Tier3 advisory: {v_perm:?}"
    );

    let mut s_unlogged = AnalysisState::new(cache);
    let v_unlogged = engine
            .analyze(
                "ALTER TABLE public.scratch ADD COLUMN tmp text; ALTER TABLE public.scratch RENAME TO scratch2;",
                &mut s_unlogged,
            )
            .unwrap();
    assert!(
        !v_unlogged
            .iter()
            .any(|v| v.rule_id == "replicated-table-breaking-ddl"),
        "UNLOGGED table must not trigger replicated-table-breaking-ddl: {v_unlogged:?}"
    );
}

#[test]
fn e2e_row_filter_eviction_uses_pre_state_pg14_gate_and_partition_cascade() {
    let mut cache = base_v12_4_cache();
    let mut parent = make_table(
        "public",
        "orders_p",
        &[("id", "bigint"), ("status", "text")],
        100,
    );
    parent.partition_type = Some("range".to_string());
    let child = make_table(
        "public",
        "orders_p_1",
        &[("id", "bigint"), ("status", "text")],
        100,
    );
    cache.relations.insert(parent.id.clone(), parent);
    cache.relations.insert(child.id.clone(), child);
    cache.inheritances.push(InheritanceCache {
        parent: ObjectId::new("public", "orders_p"),
        child: ObjectId::new("public", "orders_p_1"),
        sequence: 1,
        is_partition: true,
        detach_pending: false,
    });
    // Deliberately leave row_filter = None on PublicationState so ONLY publication_rel_columns
    // (captured in PreState before commit.rs evicts it) can trigger the rule!
    cache.publications.insert(
        "pub_leaf".to_string(),
        PublicationState {
            name: "pub_leaf".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "orders_p_1"),
                only: true,
                include_partitions: false,
                columns: None,
                row_filter: None,
            }]),
            params: vec![],
            generation: 1,
            all_sequences: false,
        },
    );
    cache.publication_rel_columns.insert(
        (
            "pub_leaf".to_string(),
            ObjectId::new("public", "orders_p_1"),
        ),
        ["status".to_string()].into_iter().collect(),
    );

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s_pg17 = AnalysisState::new(cache.clone());
    let v_pg17 = engine
        .analyze(
            "ALTER TABLE public.orders_p DROP COLUMN status CASCADE;",
            &mut s_pg17,
        )
        .unwrap();
    assert!(
        v_pg17.iter().any(|v| {
            v.rule_id == "publication-row-filter-eviction" && v.reason.contains("CASCADE")
        }),
        "PreState publication_rel_columns must catch parent CASCADE evicting leaf partition: {v_pg17:?}"
    );
    assert!(
        !s_pg17.local.publication_rel_columns.contains_key(&(
            "pub_leaf".to_string(),
            ObjectId::new("public", "orders_p_1")
        )),
        "commit.rs must evict leaf partition from post-state publication_rel_columns"
    );

    // PG 14 must gate off publication-row-filter-eviction
    let mut pg14_cache = cache;
    pg14_cache.pg_version_num = Some(140_000);
    let mut s_pg14 = AnalysisState::new(pg14_cache);
    let v_pg14 = engine
        .analyze(
            "ALTER TABLE public.orders_p DROP COLUMN status CASCADE;",
            &mut s_pg14,
        )
        .unwrap();
    assert!(
        !v_pg14
            .iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction"),
        "PG 14 must not emit publication-row-filter-eviction: {v_pg14:?}"
    );
}

#[test]
fn e2e_replica_identity_mismatch_on_alter_pub_set_options_and_drop_pk() {
    let mut cache = base_v12_4_cache();
    let mut t = make_table(
        "public",
        "docs",
        &[("id", "bigint"), ("tenant", "text")],
        100,
    );
    t.replica_identity = Some("DEFAULT".to_string());
    cache.relations.insert(t.id.clone(), t);
    cache.constraints.push(ConstraintState {
        table_id: ObjectId::new("public", "docs"),
        name: "docs_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: Some(ObjectId::new("public", "docs_pkey")),
    });
    cache
        .indexes
        .push(make_index("public", "docs_pkey", "docs", &["id"]));
    cache.publications.insert(
        "pub_ins".to_string(),
        PublicationState {
            name: "pub_ins".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "docs"),
                only: true,
                include_partitions: false,
                columns: None,
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "tenant = 'acme'".to_string(),
                )),
            }]),
            params: vec![AttributeFact {
                name: "publish".to_string(),
                namespace: None,
                value: Some("insert".to_string()),
            }],
            generation: 1,
            all_sequences: false,
        },
    );
    let engine = SafeMigrateEngine::new(Config::default());
    let mut s1 = AnalysisState::new(cache);
    let v1 = engine
        .analyze(
            "ALTER PUBLICATION pub_ins SET (publish = 'insert, update');",
            &mut s1,
        )
        .unwrap();
    assert!(
        v1.iter()
            .any(|v| v.rule_id == "replica-identity-column-mismatch"),
        "enabling update on pub with non-RI row filter must flag mismatch: {v1:?}"
    );
}

#[test]
fn e2e_unbounded_ri_full_noop_and_unknown_rows() {
    let mut cache = base_v12_4_cache();
    let mut already_full = make_table("public", "t_full", &[("id", "bigint")], 500_000);
    already_full.replica_identity = Some("FULL".to_string());
    let mut unknown_rows = make_table("public", "t_unk", &[("id", "bigint")], 0);
    unknown_rows.estimated_rows = None;
    cache
        .relations
        .insert(already_full.id.clone(), already_full);
    cache
        .relations
        .insert(unknown_rows.id.clone(), unknown_rows);

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze("ALTER TABLE public.t_full REPLICA IDENTITY FULL;", &mut s1)
        .unwrap();
    assert!(
        !v1.iter()
            .any(|v| v.rule_id == "unbounded-replica-identity-full"),
        "no-op REPLICA IDENTITY FULL must not fire: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache);
    let v2 = engine
        .analyze("ALTER TABLE public.t_unk REPLICA IDENTITY FULL;", &mut s2)
        .unwrap();
    assert!(
        v2.iter().any(|v| {
            v.rule_id == "unbounded-replica-identity-full"
                && v.tier == ViolationTier::Tier2
                && v.reason.contains("unknown row count")
        }),
        "unknown row count should emit Tier2 with honest wording: {v2:?}"
    );
}

#[test]
fn e2e_drop_publication_if_exists_noop_and_subscription_object_kind() {
    let mut cache = base_v12_4_cache();
    cache
        .logical_replication_slots
        .push(LogicalReplicationSlotCache {
            slot_name: "cdc_slot".to_string(),
            plugin: "pgoutput".to_string(),
            slot_type: "logical".to_string(),
            database: Some("app".to_string()),
            temporary: false,
            active: true,
            restart_lsn: None,
            confirmed_flush_lsn: None,
        });
    let engine = SafeMigrateEngine::new(Config::default());
    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze("DROP PUBLICATION IF EXISTS does_not_exist;", &mut s1)
        .unwrap();
    assert!(
        !v1.iter()
            .any(|v| v.rule_id == "subscription-uncoordinated-teardown"),
        "no-op DROP PUBLICATION IF EXISTS must not false-positive: {v1:?}"
    );

    let mut s2 = AnalysisState::new(cache);
    let v2 = engine
        .analyze(
            "BEGIN; CREATE SUBSCRIPTION s1 CONNECTION 'host=a' PUBLICATION p; ROLLBACK;",
            &mut s2,
        )
        .unwrap();
    assert!(
        v2.iter().any(|v| {
            v.rule_id == "concurrent-subscription-in-transaction"
                && v.object_kind
                    == safe_migrate::_internal::report::violations::ObjectKind::Subscription
        }),
        "expected ObjectKind::Subscription: {v2:?}"
    );
}

#[test]
fn e2e_unreplicated_sequence_all_tables_and_add_identity_and_unlogged_skip() {
    let mut cache = base_v12_4_cache();
    let mut perm = make_table("public", "orders", &[("id", "bigint")], 100);
    perm.identity_columns.insert(
        "id".to_string(),
        safe_migrate::_internal::model::relation::IdentityGeneration::Always,
    );
    let mut unlogged = make_table("public", "temp_orders", &[("id", "bigint")], 100);
    unlogged.persistence = Persistence::Unlogged;
    unlogged.identity_columns.insert(
        "id".to_string(),
        safe_migrate::_internal::model::relation::IdentityGeneration::Always,
    );
    let mut plain = make_table("public", "ledger", &[("id", "bigint")], 100);
    plain.columns[0].is_nullable = false;
    cache.relations.insert(perm.id.clone(), perm);
    cache.relations.insert(unlogged.id.clone(), unlogged);
    cache.relations.insert(plain.id.clone(), plain);

    let engine = SafeMigrateEngine::new(Config::default());
    let mut s1 = AnalysisState::new(cache.clone());
    let v1 = engine
        .analyze("CREATE PUBLICATION pub_all FOR ALL TABLES;", &mut s1)
        .unwrap();
    assert!(
        v1.iter().any(|v| {
            v.rule_id == "unreplicated-sequence-warning" && v.object_name == "public.orders"
        }),
        "FOR ALL TABLES must warn on permanent table with identity column: {v1:?}"
    );
    assert!(
        !v1.iter().any(|v| {
            v.rule_id == "unreplicated-sequence-warning" && v.object_name == "public.temp_orders"
        }),
        "FOR ALL TABLES must skip UNLOGGED table: {v1:?}"
    );

    let v2 = engine
        .analyze(
            "ALTER TABLE public.ledger ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY;",
            &mut s1,
        )
        .unwrap();
    assert!(
        v2.iter()
            .any(|v| v.rule_id == "unreplicated-sequence-warning"),
        "ADD GENERATED ALWAYS AS IDENTITY on published table must warn: {v2:?}"
    );
}

#[test]
fn set_type_on_column_list_only_column_is_allowed_while_row_filter_column_halts() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = base_v12_4_cache();
    cache.insert_baseline(
        ObjectId::new("public", "orders"),
        make_table(
            "public",
            "orders",
            &[("id", "bigint"), ("status", "text"), ("region", "text")],
            1000,
        ),
    );
    cache.publications.insert(
        "pub_orders".to_string(),
        PublicationState {
            name: "pub_orders".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "orders"),
                only: true,
                include_partitions: false,
                columns: Some(vec!["id".to_string(), "status".to_string()]),
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "region = 'us'".to_string(),
                )),
            }]),
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );
    let mut rel_cols = std::collections::BTreeSet::new();
    rel_cols.insert("id".to_string());
    rel_cols.insert("status".to_string());
    rel_cols.insert("region".to_string());
    cache.publication_rel_columns.insert(
        ("pub_orders".to_string(), ObjectId::new("public", "orders")),
        rel_cols,
    );

    let mut state_rf = AnalysisState::new(cache);
    let v_rf = engine
        .analyze(
            "ALTER TABLE orders ALTER COLUMN region TYPE varchar(16);",
            &mut state_rf,
        )
        .unwrap();
    assert!(
        v_rf.iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction"
                && v.tier == ViolationTier::Tier1),
        "SET TYPE on row-filter column must fire Tier1: {v_rf:#?}"
    );

    // On a publication with ONLY a column list (no row_filter), SET TYPE must NOT fire publication-row-filter-eviction.
    let mut cache_col_only = base_v12_4_cache();
    cache_col_only.insert_baseline(
        ObjectId::new("public", "orders"),
        make_table(
            "public",
            "orders",
            &[("id", "bigint"), ("status", "text")],
            1000,
        ),
    );
    cache_col_only.publications.insert(
        "pub_cols".to_string(),
        PublicationState {
            name: "pub_cols".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "orders"),
                only: true,
                include_partitions: false,
                columns: Some(vec!["id".to_string(), "status".to_string()]),
                row_filter: None,
            }]),
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );
    let mut only_cols = std::collections::BTreeSet::new();
    only_cols.insert("id".to_string());
    only_cols.insert("status".to_string());
    cache_col_only.publication_rel_columns.insert(
        ("pub_cols".to_string(), ObjectId::new("public", "orders")),
        only_cols,
    );
    let mut state_col = AnalysisState::new(cache_col_only);
    let v_col = engine
        .analyze(
            "ALTER TABLE orders ALTER COLUMN status TYPE varchar(64);",
            &mut state_col,
        )
        .unwrap();
    assert!(
        !v_col
            .iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction"),
        "SET TYPE on column-list-only column must not fire publication-row-filter-eviction: {v_col:#?}"
    );
}

#[test]
fn alter_publication_set_table_clears_stale_row_filter_column_dependencies() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = base_v12_4_cache();
    cache.insert_baseline(
        ObjectId::new("public", "orders"),
        make_table(
            "public",
            "orders",
            &[("id", "bigint"), ("status", "text")],
            1000,
        ),
    );
    cache.publications.insert(
        "pub_orders".to_string(),
        PublicationState {
            name: "pub_orders".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: qname(Some("public"), "orders"),
                only: true,
                include_partitions: false,
                columns: None,
                row_filter: Some(PublicationRowFilter::CatalogSql(
                    "status <> 'x'".to_string(),
                )),
            }]),
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );
    let mut rel_cols = std::collections::BTreeSet::new();
    rel_cols.insert("status".to_string());
    cache.publication_rel_columns.insert(
        ("pub_orders".to_string(), ObjectId::new("public", "orders")),
        rel_cols,
    );

    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze(
            "ALTER PUBLICATION pub_orders SET TABLE orders;
                 ALTER TABLE orders DROP COLUMN status;",
            &mut state,
        )
        .unwrap();
    assert!(
        !violations
            .iter()
            .any(|v| v.rule_id == "publication-row-filter-eviction"),
        "SET TABLE without row filter must clear stale publication_rel_columns: {violations:#?}"
    );
}

#[test]
fn drop_publication_warns_for_inactive_persistent_pgoutput_slot() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = base_v12_4_cache();
    cache.publications.insert(
        "pub_events".to_string(),
        PublicationState {
            name: "pub_events".to_string(),
            owner: None,
            scope: PublicationScope::AllTables { except: vec![] },
            params: vec![],
            generation: 0,
            all_sequences: false,
        },
    );
    cache
        .logical_replication_slots
        .push(LogicalReplicationSlotCache {
            slot_name: "sub_analytics_slot".to_string(),
            plugin: "pgoutput".to_string(),
            slot_type: "logical".to_string(),
            database: Some("app".to_string()),
            temporary: false,
            active: false,
            restart_lsn: None,
            confirmed_flush_lsn: None,
        });
    let mut state = AnalysisState::new(cache);
    let violations = engine
        .analyze("DROP PUBLICATION pub_events;", &mut state)
        .unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.rule_id == "subscription-uncoordinated-teardown"),
        "inactive persistent pgoutput slot must trigger subscription-uncoordinated-teardown: {violations:#?}"
    );
}

#[test]
fn truncate_on_leaf_partition_with_publish_via_partition_root_warns_non_replicated() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(base_v12_4_cache());
    engine
        .analyze(
            "CREATE TABLE public.events (id bigint, created_at timestamptz) PARTITION BY RANGE (created_at);
             CREATE TABLE public.events_2025 PARTITION OF public.events FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
             CREATE PUBLICATION events_pub FOR TABLE public.events WITH (publish = 'insert, update, delete, truncate', publish_via_partition_root = true);",
            &mut state,
        )
        .unwrap();
    for name in ["events", "events_2025"] {
        if let Some(safe_migrate::_internal::model::relation::RelationOverlay::Present(rel)) = state
            .local
            .relations
            .get_mut(&crate::_internal::ast::identifiers::ObjectId::new(
                "public", name,
            ))
        {
            rel.generation = 0;
        }
    }
    let v = engine
        .analyze("TRUNCATE public.events_2025;", &mut state)
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "replicated-table-breaking-ddl"
                && x.tier == ViolationTier::Tier2
                && x.reason.contains("is not replicated")
                && x.reason.contains("publish_via_partition_root")),
        "TRUNCATE on leaf partition under publish_via_partition_root must warn that it is not replicated: {v:#?}"
    );
}

#[test]
fn row_filter_eviction_skips_unrelated_column_set_type() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut state = AnalysisState::new(base_v12_4_cache());
    engine
        .analyze(
            "CREATE TABLE public.orders (id bigint PRIMARY KEY, tenant_id integer NOT NULL, notes varchar(50));
             CREATE PUBLICATION orders_pub FOR TABLE public.orders WHERE (tenant_id = 42);",
            &mut state,
        )
        .unwrap();
    let v = engine
        .analyze(
            "ALTER TABLE public.orders ALTER COLUMN notes TYPE text;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| x.rule_id == "publication-row-filter-eviction"),
        "ALTER COLUMN TYPE on column not referenced in row filter must not emit publication-row-filter-eviction: {v:#?}"
    );
}

#[test]
fn leaf_partition_column_drop_detects_published_ancestor_partitioned_table() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = base_v12_4_cache();
    let mut parent = RelationState::new(
        ObjectId::new("public", "events"),
        ObjectId::new("public", "postgres"),
        0,
        Some(100_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    parent.partition_type = Some("RANGE".into());
    parent.columns.push(Column::migration_created(
        "id".into(),
        Some("bigint".into()),
        false,
        None,
    ));
    parent.columns.push(Column::migration_created(
        "payload".into(),
        Some("text".into()),
        true,
        None,
    ));
    let mut leaf = RelationState::new(
        ObjectId::new("public", "events_2025"),
        ObjectId::new("public", "postgres"),
        0,
        Some(50_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    leaf.columns.push(Column::migration_created(
        "id".into(),
        Some("bigint".into()),
        false,
        None,
    ));
    leaf.columns.push(Column::migration_created(
        "payload".into(),
        Some("text".into()),
        true,
        None,
    ));
    cache.insert_baseline(ObjectId::new("public", "events"), parent);
    cache.insert_baseline(ObjectId::new("public", "events_2025"), leaf);

    let mut state = AnalysisState::new(cache);
    state
        .local
        .graph
        .add_edge(safe_migrate::_internal::analysis::graph::DependencyEdge {
            dependent: ObjectId::new("public", "events_2025"),
            referenced: ObjectId::new("public", "events"),
            kind: safe_migrate::_internal::analysis::graph::DependencyKind::PartitionOf,
        });
    engine
        .analyze(
            "CREATE PUBLICATION events_pub FOR TABLE public.events (id, payload);",
            &mut state,
        )
        .unwrap();
    let v = engine
        .analyze(
            "ALTER TABLE public.events_2025 ALTER COLUMN payload TYPE varchar(64);",
            &mut state,
        )
        .unwrap();
    assert!(
        v.iter()
            .any(|x| x.rule_id == "replicated-table-breaking-ddl"),
        "ALTER COLUMN TYPE on a leaf partition whose partitioned parent is published must trigger replicated-table-breaking-ddl: {v:#?}"
    );
}

#[test]
fn bare_index_replica_identity_is_not_treated_as_nothing() {
    let engine = SafeMigrateEngine::new(Config::default());
    let mut cache = base_v12_4_cache();
    let mut rel = RelationState::new(
        ObjectId::new("public", "items"),
        ObjectId::new("public", "postgres"),
        0,
        Some(10_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(Column::migration_created(
        "id".into(),
        Some("bigint".into()),
        false,
        None,
    ));
    rel.columns.push(Column::migration_created(
        "status".into(),
        Some("text".into()),
        true,
        None,
    ));
    rel.replica_identity = Some("i".into());
    cache.insert_baseline(ObjectId::new("public", "items"), rel);

    let mut state = AnalysisState::new(cache);
    let v = engine
        .analyze(
            "CREATE PUBLICATION items_pub FOR TABLE public.items;
             UPDATE public.items SET status = 'done' WHERE id = 1;",
            &mut state,
        )
        .unwrap();
    assert!(
        !v.iter()
            .any(|x| x.rule_id == "publication-missing-replica-identity"),
        "Baseline replica_identity = 'i' (USING INDEX) must not be misclassified as REPLICA IDENTITY NOTHING: {v:#?}"
    );
}
