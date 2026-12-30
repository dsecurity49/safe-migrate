use super::*;
use crate::_internal::model::index::{IndexPredicate, index_keys};

/// Coverage for a hand-built cache that retrieved the whole catalog.
fn fully_covering(schemas: Option<&[String]>) -> CatalogCoverage {
    CatalogCoverage::for_families(SchemaCoverage::from_sync_scope(schemas), CatalogFamily::ALL)
}

/// A hand-built cache that retrieved the whole catalog, ready for
/// `validate_semantics`.
fn synced_cache() -> DbCache {
    let mut cache = DbCache::new();
    cache.coverage = fully_covering(None);
    cache
}

fn table(id: ObjectId, columns: &[&str]) -> RelationState {
    let mut relation = RelationState::new(
        id,
        ObjectId::new("", "postgres"),
        0,
        None,
        RelationKind::Table,
        crate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    relation.columns = columns
        .iter()
        .map(|name| crate::_internal::model::column::Column {
            name: (*name).to_string(),
            data_type: Some("integer".to_string()),
            type_id: None,
            is_nullable: false,
            default: None,
            avg_width: Some(4),
            default_expr_text: None,
            type_modifier: None,
            storage: None,
            compression: None,
            statistics_target: None,
            options: Default::default(),
            generated: None,
        })
        .collect();
    relation
}

#[test]
fn every_legacy_cache_variant_is_rejected_generically() {
    for (versioned, expected_version) in [
        (DbCacheVersioned::V1, 1),
        (DbCacheVersioned::V2, 2),
        (DbCacheVersioned::V3, 3),
        (DbCacheVersioned::V4, 4),
        (DbCacheVersioned::V5, 5),
        (DbCacheVersioned::V6, 6),
        (DbCacheVersioned::V7, 7),
        (DbCacheVersioned::V8, 8),
        (DbCacheVersioned::V9, 9),
        (DbCacheVersioned::V10, 10),
        (DbCacheVersioned::V11, 11),
        (DbCacheVersioned::V12, 12),
        (DbCacheVersioned::V12_1, 12),
        (DbCacheVersioned::V12_2, 12),
        (DbCacheVersioned::V12_3, 12),
        (DbCacheVersioned::V12_4, 12),
        (DbCacheVersioned::V12_5, 12),
    ] {
        assert_eq!(versioned.format_version(), expected_version);
        assert_eq!(
            versioned.into_cache().unwrap_err(),
            "This cache format is unsupported. Run `safe-migrate sync` to rebuild it."
        );
    }
}

#[test]
fn current_cache_format_is_v15() {
    assert_eq!(CACHE_FORMAT_VERSION, 15);
    assert_eq!(DbCacheVersioned::V14.format_version(), 14);
    assert_eq!(DbCacheVersioned::V15(Box::default()).format_version(), 15);
    assert_eq!(DbCacheVersioned::V15(Box::default()).minor_version(), 0);
    assert_eq!(CACHE_MAGIC, b"SMCACHE15");
    assert_eq!(DbCacheVersioned::V13.format_version(), 13);
    assert_eq!(
        DbCacheVersioned::V13.into_cache().unwrap_err(),
        "This cache format is unsupported. Run `safe-migrate sync` to rebuild it."
    );
}

#[cfg(feature = "cache-io")]
#[test]
fn v13_cache_file_returns_clean_resync_error() {
    use crate::api::{Baseline, Config};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy_v13.cache");
    let compressed = zstd::stream::encode_all(b"SMCACHE13legacy".as_slice(), 1).unwrap();
    std::fs::write(&path, compressed).unwrap();
    let err = Baseline::load(&path, &Config::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unsupported cache format") && err.contains("safe-migrate sync"),
        "expected clean V13 resync error, got: {err}"
    );
}

#[test]
fn legacy_cache_versions_are_rejected_before_validation() {
    assert!(DbCacheVersioned::V9.into_cache().is_err());
    assert_eq!(DbCacheVersioned::V11.format_version(), 11);
    assert!(DbCacheVersioned::V11.into_cache().is_err());
    assert_eq!(DbCacheVersioned::V12_5.format_version(), 12);
    assert!(DbCacheVersioned::V12_5.into_cache().is_err());
    assert!(DbCacheVersioned::V1.into_cache().is_err());
}

#[test]
fn a_default_cache_claims_no_coverage_and_is_therefore_invalid() {
    // Nothing was read, so nothing can be proven absent.
    let cache = DbCache::new();
    assert!(cache.coverage.families.is_empty());
    assert!(cache.validate_semantics().is_err());
}

#[test]
fn coverage_records_exactly_the_families_whose_loaders_ran() {
    let mut builder = CatalogCoverageBuilder::from_sync_scope(None);
    builder.record(CatalogFamily::Schemas);
    builder.record(CatalogFamily::Types);

    let coverage = builder.finish();
    assert!(coverage.has(CatalogFamily::Schemas));
    assert!(coverage.has(CatalogFamily::Types));
    assert!(!coverage.has(CatalogFamily::Relations));
}

#[test]
fn a_synchronized_baseline_records_every_family() {
    // Reaching the end of `populate_cache_from_client` records all of them.
    let mut builder = CatalogCoverageBuilder::from_sync_scope(None);
    for family in CatalogFamily::ALL {
        builder.record(*family);
    }
    let coverage = builder.finish();
    assert_eq!(coverage.families.len(), CatalogFamily::ALL.len());
    assert!(synced_cache().validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_an_unsupported_postgresql_version() {
    let mut cache = synced_cache();
    cache.pg_version_num = Some(130_000);

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("PostgreSQL 14 through 19 is required"));

    let mut cache = synced_cache();
    cache.pg_version_num = Some(200_000);

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("PostgreSQL 14 through 19 is required"));
}

#[test]
fn current_cache_rejects_malformed_relation_and_column_options() {
    let id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    let mut relation = table(id.clone(), &["id"]);
    relation
        .table_options
        .insert("".to_string(), "1".to_string());
    cache.insert_baseline(id.clone(), relation);
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("malformed table option")
    );

    let mut cache = synced_cache();
    let mut relation = table(id.clone(), &["id"]);
    relation.columns[0]
        .options
        .insert("n_distinct".to_string(), "".to_string());
    cache.insert_baseline(id, relation);
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("malformed column option")
    );
}

#[test]
fn current_cache_rejects_external_boundary_identity_outside_scope() {
    let mut cache = synced_cache();
    let schemas = vec!["public".to_string()];
    cache.coverage = fully_covering(Some(&schemas));
    cache.metadata.schemas = Some(schemas.clone());
    // The scoped endpoint is the one that must lie inside the scope.
    cache
        .scoped_external_dependencies
        .push(ScopedDependencyEdge::new(
            CatalogFamily::Relations,
            ObjectId::new("omitted", "scoped"),
            ObjectId::new("public", "table"),
        ));

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("outside the cache schema scope"), "{error}");

    // An external endpoint inside the scope is the contradictory case.
    let mut cache = synced_cache();
    cache.coverage = fully_covering(Some(&schemas));
    cache.metadata.schemas = Some(schemas);
    cache
        .scoped_external_dependencies
        .push(ScopedDependencyEdge::new(
            CatalogFamily::Relations,
            ObjectId::new("public", "scoped"),
            ObjectId::new("public", "table"),
        ));
    let error = cache.validate_semantics().unwrap_err();
    assert!(
        error.contains("must not be in the cache schema scope"),
        "{error}"
    );
}

#[test]
fn current_cache_accepts_unresolvable_external_endpoint() {
    let mut cache = synced_cache();
    let schemas = vec!["public".to_string()];
    cache.coverage = fully_covering(Some(&schemas));
    cache.metadata.schemas = Some(schemas);
    cache
        .scoped_external_dependencies
        .push(ScopedDependencyEdge::unresolved_external(
            CatalogFamily::Relations,
            ObjectId::new("public", "scoped"),
        ));

    // An unresolvable dependent is exposure we can neither model nor name,
    // so it is recorded rather than rejected.
    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn scoped_external_edges_keep_family_distinct() {
    let mut cache = synced_cache();
    let schemas = vec!["public".to_string()];
    cache.coverage = fully_covering(Some(&schemas));
    cache.metadata.schemas = Some(schemas);
    let scoped = ObjectId::new("public", "widget");
    let external = ObjectId::new("other", "widget");
    cache
        .scoped_external_dependencies
        .push(ScopedDependencyEdge::new(
            CatalogFamily::Indexes,
            scoped.clone(),
            external.clone(),
        ));
    cache
        .scoped_external_dependencies
        .push(ScopedDependencyEdge::new(
            CatalogFamily::Relations,
            scoped,
            external,
        ));

    // A table and an index may share an identity, so the family stays part
    // of the key and the duplicate check does not fire.
    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_mismatched_embedded_identity() {
    let mut cache = synced_cache();
    cache.schemas.insert(
        "app".to_string(),
        SchemaState {
            name: "other".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("schema cache key 'app'"));
}

#[test]
fn current_cache_rejects_mismatched_schema_coverage() {
    let mut cache = synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("schema coverage disagrees"));
}

#[test]
fn current_cache_rejects_typed_table_with_missing_or_mismatched_type() {
    let table_id = ObjectId::new("public", "addresses");
    let type_id = ObjectId::new("public", "address");
    let mut cache = synced_cache();
    let mut relation = table(table_id.clone(), &["zip"]);
    relation.of_type = Some(type_id.clone());
    cache.insert_baseline(table_id.clone(), relation.clone());
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("references missing composite type")
    );

    cache.types.insert(
        type_id,
        TypeState {
            id: ObjectId::new("public", "address"),
            generation: 0,
            owner: ObjectId::new("", "postgres"),
            kind: TypeKind::Composite {
                fields: vec![crate::_internal::model::types::CompositeFieldState {
                    name: "street".to_string(),
                    data_type: "text".to_string(),
                    data_type_id: None,
                    collation: None,
                    collation_id: None,
                }],
            },
        },
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("does not match composite type")
    );
}

#[test]
fn current_cache_rejects_invalid_foreign_key_column_identity() {
    let child = ObjectId::new("public", "child");
    let parent = ObjectId::new("public", "parent");
    let mut cache = synced_cache();
    cache.insert_baseline(child.clone(), table(child.clone(), &["parent_id"]));
    cache.insert_baseline(parent.clone(), table(parent.clone(), &["id"]));
    cache.constraints.push(ConstraintState {
        table_id: child.clone(),
        name: "child_parent_id_fkey".to_string(),
        kind: crate::_internal::model::constraint::ConstraintKind::ForeignKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });
    cache.foreign_keys.push(ForeignKeyCache {
        constraint_name: "child_parent_id_fkey".to_string(),
        from_table: child,
        to_table: parent,
        from_columns: vec!["missing".to_string()],
        to_columns: vec!["id".to_string()],
        pk_fk_equality_operators: vec!["=".to_string()],
        pk_pk_equality_operators: vec!["=".to_string()],
        fk_fk_equality_operators: vec!["=".to_string()],
    });

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("missing source column 'public.child.missing'"));
}

#[test]
fn current_cache_rejects_repeated_foreign_key_columns() {
    let child = ObjectId::new("public", "child");
    let parent = ObjectId::new("public", "parent");
    let mut cache = synced_cache();
    cache.insert_baseline(child.clone(), table(child.clone(), &["a", "b"]));
    cache.insert_baseline(parent.clone(), table(parent.clone(), &["id", "other"]));
    cache.constraints.push(ConstraintState {
        table_id: child.clone(),
        name: "child_parent_fkey".to_string(),
        kind: ConstraintKind::ForeignKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });
    cache.foreign_keys.push(ForeignKeyCache {
        constraint_name: "child_parent_fkey".to_string(),
        from_table: child,
        to_table: parent,
        from_columns: vec!["a".to_string(), "a".to_string()],
        to_columns: vec!["id".to_string(), "other".to_string()],
        pk_fk_equality_operators: vec!["=".to_string(), "=".to_string()],
        pk_pk_equality_operators: vec!["=".to_string(), "=".to_string()],
        fk_fk_equality_operators: vec!["=".to_string(), "=".to_string()],
    });

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("repeats source column 'a'"));
}

#[test]
fn current_cache_rejects_incomplete_foreign_key_operator_evidence() {
    let child = ObjectId::new("public", "child");
    let parent = ObjectId::new("public", "parent");
    let mut cache = synced_cache();
    cache.insert_baseline(child.clone(), table(child.clone(), &["parent_id"]));
    cache.insert_baseline(parent.clone(), table(parent.clone(), &["id"]));
    cache.constraints.push(ConstraintState {
        table_id: child.clone(),
        name: "child_parent_fkey".into(),
        kind: ConstraintKind::ForeignKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });
    cache.foreign_keys.push(ForeignKeyCache {
        constraint_name: "child_parent_fkey".into(),
        from_table: child,
        to_table: parent,
        from_columns: vec!["parent_id".into()],
        to_columns: vec!["id".into()],
        pk_fk_equality_operators: vec!["".into()],
        pk_pk_equality_operators: vec!["=".into()],
        fk_fk_equality_operators: vec!["=".into()],
    });

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("incomplete PK/FK equality-operator evidence"));
}

#[test]
fn current_cache_accepts_a_valid_primary_key_record() {
    let parent = ObjectId::new("public", "parent");
    let mut cache = synced_cache();
    cache.insert_baseline(parent.clone(), table(parent.clone(), &["id"]));
    cache.constraints.push(ConstraintState {
        table_id: parent.clone(),
        name: "parent_pkey".to_string(),
        kind: ConstraintKind::PrimaryKey,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });
    cache.constraint_keys.push(ConstraintKeyCache {
        table_id: parent,
        constraint_name: "parent_pkey".to_string(),
        columns: vec!["id".to_string()],
        is_primary: true,
    });

    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_accepts_non_unique_exclusion_backing_index() {
    let table_id = ObjectId::new("public", "ranges");
    let index_id = ObjectId::new("public", "ranges_excl");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.indexes.push(IndexCache {
        index_id: index_id.clone(),
        table_id: table_id.clone(),
        definition: IndexDefinition {
            method: Some("gist".into()),
            keys: index_keys(vec!["id".to_string()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".to_string()],
        dependency_columns_known: true,
        is_immediate: true,
    });
    cache.constraints.push(ConstraintState {
        table_id,
        name: "ranges_excl_constraint".to_string(),
        kind: ConstraintKind::Exclusion,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: Some(index_id),
    });

    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_population_state_on_non_materialized_relation() {
    let table_id = ObjectId::new("public", "events");
    let mut relation = table(table_id.clone(), &[]);
    relation.is_populated = Some(true);
    let mut cache = synced_cache();
    cache.insert_baseline(table_id, relation);

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("materialized-view population state"));
}

#[test]
fn current_cache_rejects_inconsistent_role_membership_edges() {
    let member = ObjectId::new("", "member");
    let parent = ObjectId::new("", "parent");
    let mut cache = synced_cache();
    cache.roles.insert(
        member.clone(),
        RoleState {
            id: member.clone(),
            can_login: true,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: vec![parent.clone()],
        },
    );
    cache.roles.insert(
        parent.clone(),
        RoleState {
            id: parent,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("SET ROLE access") && error.contains("without membership"));
}

#[test]
fn current_cache_rejects_membership_options_without_membership() {
    let member = ObjectId::new("", "member");
    let parent = ObjectId::new("", "parent");
    let mut cache = synced_cache();
    cache.roles.insert(
        member.clone(),
        RoleState {
            id: member,
            can_login: true,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: vec![parent.clone()],
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    cache.roles.insert(
        parent.clone(),
        RoleState {
            id: parent,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("ADMIN option") && error.contains("without membership"));
}

#[test]
fn current_cache_rejects_circular_role_membership() {
    let first = ObjectId::new("", "first");
    let second = ObjectId::new("", "second");
    let mut cache = synced_cache();
    cache.roles.insert(
        first.clone(),
        RoleState {
            id: first.clone(),
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: vec![second.clone()],
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: vec![second.clone()],
        },
    );
    cache.roles.insert(
        second.clone(),
        RoleState {
            id: second,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: vec![first.clone()],
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: vec![first],
        },
    );

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("circular path"));
}

#[test]
fn current_cache_rejects_schema_qualified_role_identity() {
    let role = ObjectId::new("public", "app_role");
    let mut cache = synced_cache();
    cache.roles.insert(
        role.clone(),
        RoleState {
            id: role,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("cluster role namespace"));
}

#[test]
fn current_cache_rejects_schema_qualified_role_membership_target() {
    let member = ObjectId::new("", "member");
    let parent = ObjectId::new("public", "parent");
    let mut cache = synced_cache();
    cache.roles.insert(
        member.clone(),
        RoleState {
            id: member,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: vec![parent.clone()],
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: vec![parent.clone()],
        },
    );
    cache.roles.insert(
        parent.clone(),
        RoleState {
            id: parent,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("cluster role namespace"));
}

#[test]
fn current_cache_rejects_invalid_column_inheritance_provenance() {
    for (column, parent_count, is_local) in [
        ("missing", 1, false),
        ("id", 0, false),
        ("id", u32::MAX, true),
    ] {
        let id = ObjectId::new("public", "entries");
        let mut relation = table(id.clone(), &["id"]);
        relation.column_inheritance.insert(
            column.into(),
            crate::_internal::model::relation::ColumnInheritance {
                parent_count,
                is_local,
            },
        );
        let mut cache = synced_cache();
        cache.insert_baseline(id, relation);
        assert!(
            cache
                .validate_semantics()
                .unwrap_err()
                .contains("inheritance provenance")
        );
    }
}

#[test]
fn current_cache_rejects_ambiguous_relation_columns() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id, &["id", "id"]));

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("duplicate column 'id'"));
}

#[test]
fn current_cache_rejects_empty_relation_column_identity() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id, &[""]));

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("empty identity"));
}

#[test]
fn current_cache_rejects_noncanonical_object_identities() {
    let mut quoted_whitespace = synced_cache();
    let id = ObjectId::new("public", " ");
    quoted_whitespace
        .relations
        .insert(id.clone(), table(id, &[" "]));
    assert!(quoted_whitespace.validate_semantics().is_ok());

    let mut empty_name = synced_cache();
    let id = ObjectId::new("public", "");
    empty_name.relations.insert(id.clone(), table(id, &[]));
    let error = empty_name.validate_semantics().unwrap_err();
    assert!(error.contains("empty object name"));

    let mut inferred = synced_cache();
    let mut id = ObjectId::new("public", "items");
    id.inferred_schema = true;
    inferred.relations.insert(id.clone(), table(id, &[]));
    let error = inferred.validate_semantics().unwrap_err();
    assert!(error.contains("inferred schema identity"));
}

#[test]
fn current_cache_rejects_ambiguous_schema_scope_and_search_path() {
    let mut duplicate_scope = DbCache::new();
    duplicate_scope.metadata.schemas = Some(vec!["app".into(), "app".into()]);
    let error = duplicate_scope.validate_semantics().unwrap_err();
    assert!(error.contains("duplicate schema 'app'"));

    let mut duplicate_path = DbCache::new();
    duplicate_path.search_path = vec!["public".into(), "public".into()];
    let error = duplicate_path.validate_semantics().unwrap_err();
    assert!(error.contains("search path contains duplicate schema 'public'"));
}

#[test]
fn current_cache_accepts_explicit_scope_in_caller_order() {
    let scope = vec!["public".to_string(), "app".to_string()];
    let mut cache = synced_cache();
    cache.metadata.schemas = Some(scope.clone());
    cache.coverage = fully_covering(Some(&scope));
    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_owner_absent_from_role_catalog() {
    let table_id = ObjectId::new("public", "items");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id, &[]));
    let role_id = ObjectId::new("", "known_owner");
    cache.roles.insert(
        role_id.clone(),
        RoleState {
            id: role_id,
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("relation owner identity 'postgres'"));
}

#[test]
fn current_cache_rejects_empty_provenance_identities() {
    let mut cache = synced_cache();
    cache.metadata.source_role = Some(String::new());
    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("empty source role identity"));

    let mut cache = synced_cache();
    cache.metadata.source_search_path = Some(vec![String::new()]);
    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("source search path contains an empty"));

    let mut cache = synced_cache();
    cache.metadata.source_existing_schemas = Some(vec![String::new()]);
    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("source existing schemas contain an empty"));
}

#[test]
fn current_cache_rejects_malformed_publication_scope_metadata() {
    let table = crate::_internal::analysis::facts::PublicationObjectFact::Table {
        name: crate::_internal::ast::identifiers::QualifiedName::new(
            Some(crate::_internal::ast::identifiers::Ident::new(
                "public", false,
            )),
            crate::_internal::ast::identifiers::Ident::new("items", false),
        ),
        only: false,
        include_partitions: false,
        columns: Some(vec!["id".into(), "id".into()]),
        row_filter: None,
    };
    let mut cache = synced_cache();
    cache.publications.insert(
        "pub_items".into(),
        PublicationState {
            name: "pub_items".into(),
            owner: None,
            scope: crate::_internal::analysis::facts::PublicationScope::Explicit(vec![
                table.clone(),
                table,
            ]),
            params: Vec::new(),
            generation: 0,
            all_sequences: false,
        },
    );

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("empty or duplicate table column"));
}

#[test]
fn current_cache_rejects_subscription_owner_outside_role_catalog() {
    let mut cache = synced_cache();
    cache.roles.insert(
        ObjectId::new("", "present_owner"),
        RoleState {
            id: ObjectId::new("", "present_owner"),
            can_login: false,
            is_superuser: false,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    cache.subscriptions.insert(
        "sub".into(),
        SubscriptionState {
            name: "sub".into(),
            owner: Some("missing_owner".into()),
            connection: crate::_internal::analysis::facts::ConnectionTarget::Redacted,
            publications: vec!["pub".into()],
            params: None,
            enabled: true,
            slot_name: None,
            generation: 0,
        },
    );

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("owner 'missing_owner' is absent"));
}

#[test]
fn current_cache_rejects_duplicate_view_dependencies() {
    let view = ObjectId::new("public", "active_entries");
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    let mut view_state = table(view.clone(), &["id"]);
    view_state.kind = RelationKind::View;
    cache.insert_baseline(view.clone(), view_state);
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    let dependency = ViewDependencyCache {
        dependent: view,
        referenced: table_id,
        referenced_column: Some("id".into()),
    };
    cache.dependencies = vec![dependency.clone(), dependency];

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("appears more than once"));
}

#[test]
fn a_synced_cache_carries_view_dependencies_on_routines_and_types() {
    let view = ObjectId::new("public", "vsync");
    let mut cache = synced_cache();
    let mut view_state = table(view.clone(), &["a"]);
    view_state.kind = RelationKind::View;
    cache.insert_baseline(view.clone(), view_state);
    let routine = ObjectId::new("public", "fsync(integer)");
    let ty = ObjectId::new("public", "tsync_t");
    cache.view_object_dependencies = vec![
        ViewObjectDependencyCache {
            dependent: view.clone(),
            target: ViewDependencyTarget::Routine {
                routine: routine.clone(),
            },
        },
        ViewObjectDependencyCache {
            dependent: view.clone(),
            target: ViewDependencyTarget::Type { ty: ty.clone() },
        },
    ];
    cache
        .validate_semantics()
        .expect("valid view object dependencies");

    let state = crate::_internal::analysis::state::AnalysisState::new(cache);
    let edges = state.local.graph.views_for_function(&routine);
    assert_eq!(edges.len(), 1, "a synced view must block its routine");
    let edges = state.local.graph.views_for_type(&ty);
    assert_eq!(edges.len(), 1, "a synced view must block its type");
}

#[test]
fn current_cache_rejects_empty_view_dependency_column() {
    let view = ObjectId::new("public", "active_entries");
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    let mut view_state = table(view.clone(), &["id"]);
    view_state.kind = RelationKind::View;
    cache.insert_baseline(view.clone(), view_state);
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.dependencies.push(ViewDependencyCache {
        dependent: view,
        referenced: table_id,
        referenced_column: Some(String::new()),
    });

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("empty referenced column identity"));
}

#[test]
fn current_cache_rejects_privilege_for_missing_role() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    let mut relation = table(table_id.clone(), &["id"]);
    relation.privileges.grants.insert(
        ObjectId::new("", "missing_role"),
        [crate::_internal::model::relation::Privilege::Select]
            .into_iter()
            .collect(),
    );
    cache.insert_baseline(table_id, relation);

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("missing grantee role"));
}

#[test]
fn current_cache_allows_public_privilege_grantee() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    let mut relation = table(table_id.clone(), &["id"]);
    relation.privileges.grants.insert(
        ObjectId::new("", "public"),
        [crate::_internal::model::relation::Privilege::Select]
            .into_iter()
            .collect(),
    );
    cache.insert_baseline(table_id, relation);

    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_repeated_constraint_key_columns() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(
        table_id.clone(),
        table(table_id.clone(), &["id", "tenant_id"]),
    );
    cache.constraints.push(ConstraintState {
        table_id: table_id.clone(),
        name: "entries_key".to_string(),
        kind: ConstraintKind::Unique,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });
    cache.constraint_keys.push(ConstraintKeyCache {
        table_id,
        constraint_name: "entries_key".to_string(),
        columns: vec!["id".to_string(), "id".to_string()],
        is_primary: false,
    });

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("constraint key 'public.entries.entries_key' repeats column 'id'"));
}

#[test]
fn scoped_cache_accepts_a_dependency_to_an_omitted_schema() {
    let view_id = ObjectId::new("app", "v");
    let mut cache = synced_cache();
    cache.metadata.schemas = Some(vec!["app".to_string()]);
    cache.coverage = fully_covering(cache.metadata.schemas.as_deref());
    cache.insert_baseline(
        view_id.clone(),
        RelationState::new(
            view_id.clone(),
            ObjectId::new("", "postgres"),
            0,
            None,
            crate::_internal::model::relation::RelationKind::View,
            crate::_internal::model::relation::Persistence::Permanent,
            0,
        ),
    );
    cache.dependencies.push(ViewDependencyCache {
        dependent: view_id,
        referenced: ObjectId::new("tenant", "base"),
        referenced_column: None,
    });

    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_view_dependency_on_a_missing_column() {
    let table_id = ObjectId::new("public", "entries");
    let view_id = ObjectId::new("public", "entry_view");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.insert_baseline(
        view_id.clone(),
        RelationState::new(
            view_id.clone(),
            ObjectId::new("", "postgres"),
            0,
            None,
            RelationKind::View,
            crate::_internal::model::relation::Persistence::Permanent,
            0,
        ),
    );
    cache.dependencies.push(ViewDependencyCache {
        dependent: view_id,
        referenced: table_id,
        referenced_column: Some("missing".to_string()),
    });

    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("references missing column")
    );
}

#[test]
fn current_cache_rejects_view_dependency_with_a_non_view_dependent() {
    let table_id = ObjectId::new("public", "entries");
    let referenced_id = ObjectId::new("public", "source");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.insert_baseline(referenced_id.clone(), table(referenced_id.clone(), &["id"]));
    cache.dependencies.push(ViewDependencyCache {
        dependent: table_id,
        referenced: referenced_id,
        referenced_column: Some("id".to_string()),
    });

    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("has a non-view dependent")
    );
}

#[test]
fn current_cache_rejects_constraint_dependency_on_a_missing_column() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache
        .constraints
        .push(crate::_internal::model::constraint::ConstraintState {
            table_id: table_id.clone(),
            name: "entries_check".to_string(),
            kind: crate::_internal::model::constraint::ConstraintKind::Check,
            validated: true,
            enforced: true,
            definition: Some("id > 0".to_string()),
            backing_index: None,
        });
    cache
        .constraint_dependencies
        .push(ConstraintDependencyCache {
            table_id,
            constraint_name: "entries_check".to_string(),
            columns: vec!["missing".to_string()],
        });

    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("constraint dependency")
    );
}

#[test]
fn current_cache_rejects_generated_dependency_on_a_missing_source_column() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id", "total"]));
    cache
        .generated_column_dependencies
        .push(GeneratedColumnDependencyCache {
            table_id,
            column_name: "total".to_string(),
            depends_on_column: "missing".to_string(),
        });

    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("generated column dependency")
    );
}

#[test]
fn current_cache_rejects_self_referencing_generated_dependency() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["total"]));
    cache
        .generated_column_dependencies
        .push(GeneratedColumnDependencyCache {
            table_id,
            column_name: "total".to_string(),
            depends_on_column: "total".to_string(),
        });

    let error = cache.validate_semantics().unwrap_err();
    assert!(error.contains("cannot depend on itself"));
}

#[test]
fn current_cache_rejects_duplicate_generated_dependency_rows() {
    let table_id = ObjectId::new("public", "entries");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id", "total"]));
    let dependency = GeneratedColumnDependencyCache {
        table_id,
        column_name: "total".to_string(),
        depends_on_column: "id".to_string(),
    };
    cache.generated_column_dependencies.push(dependency.clone());
    cache.generated_column_dependencies.push(dependency);

    assert!(cache.validate_semantics().unwrap_err().contains(
        "generated column dependency 'public.entries.total -> id' appears more than once"
    ));
}
#[test]
fn current_cache_rejects_dangling_index_relationship() {
    let mut cache = synced_cache();
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("public", "items_idx"),
        table_id: ObjectId::new("public", "items"),
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec!["id".into()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("references missing relation 'public.items'"));
}

#[test]
fn current_cache_rejects_index_in_a_different_schema_than_relation() {
    let table_id = ObjectId::new("public", "items");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("other", "items_idx"),
        table_id,
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec!["id".into()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("must be in the same schema as indexed relation"));
}

#[test]
fn current_cache_rejects_index_colliding_with_relation_namespace_object() {
    let table_id = ObjectId::new("public", "items");
    let index_id = ObjectId::new("public", "shared_name");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id, &["id"]));
    cache.insert_baseline(index_id.clone(), table(index_id.clone(), &["id"]));
    cache.indexes.push(IndexCache {
        index_id,
        table_id: ObjectId::new("public", "items"),
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec!["id".into()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: true,
        is_immediate: true,
    });

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("collides with another relation-namespace object"));
}

#[test]
fn current_cache_rejects_sequence_colliding_with_relation_namespace_object() {
    let table_id = ObjectId::new("public", "items");
    let shared_id = ObjectId::new("public", "shared_name");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id, &["id"]));
    cache.insert_baseline(shared_id.clone(), table(shared_id.clone(), &["id"]));
    cache.sequences.insert(
        shared_id.clone(),
        SequenceState {
            id: shared_id,
            owner: ObjectId::new("", "postgres"),
            owned_by: None,
            kind: crate::_internal::model::sequence::SequenceKind::Owned,
            parameters: Default::default(),
            runtime: crate::_internal::model::sequence::SequenceRuntime::unknown(),
            runtime_exact: false,
            generation: 0,
        },
    );

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("collides with another relation-namespace object"));
}

#[test]
fn current_cache_rejects_trigger_in_a_different_schema_than_table() {
    let table_id = ObjectId::new("public", "items");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.triggers.push(TriggerCache {
        trigger_id: ObjectId::new("other", "items_trigger"),
        table_id,
        function_id: ObjectId::new("public", "items_trigger_fn()"),
        row_level: true,
        parent_trigger_id: None,
        enabled_mode: TriggerEnableMode::Origin,
        update_of_columns: Vec::new(),
        when_columns: Vec::new(),
    });

    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("must be in the same schema as trigger table"));
}

#[test]
fn current_cache_rejects_index_without_complete_dependency_evidence() {
    let table_id = ObjectId::new("public", "items");
    let mut cache = synced_cache();
    cache.insert_baseline(table_id.clone(), table(table_id.clone(), &["id"]));
    cache.indexes.push(IndexCache {
        index_id: ObjectId::new("public", "items_idx"),
        table_id,
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec!["id".into()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: false,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec!["id".into()],
        dependency_columns_known: false,
        is_immediate: true,
    });

    assert!(
        DbCacheVersioned::current(cache)
            .into_cache()
            .unwrap_err()
            .contains("missing complete dependency-column evidence")
    );
}

#[test]
fn current_cache_validates_stable_direct_inheritance() {
    let parent = ObjectId::new("public", "parent");
    let child = ObjectId::new("public", "child");
    let mut cache = synced_cache();
    cache.search_path.clear();
    cache.insert_baseline(parent.clone(), table(parent.clone(), &["id"]));
    cache.insert_baseline(child.clone(), table(child.clone(), &["id"]));
    cache.inheritances.push(InheritanceCache {
        child: child.clone(),
        parent: parent.clone(),
        sequence: 1,
        is_partition: false,
        detach_pending: false,
    });
    assert!(
        DbCacheVersioned::current(cache.clone())
            .into_cache()
            .is_ok()
    );

    cache.inheritances[0].detach_pending = true;
    let error = DbCacheVersioned::current(cache).into_cache().unwrap_err();
    assert!(error.contains("pending detach requires"));
}

#[test]
fn current_cache_accepts_pending_partition_detach() {
    let parent = ObjectId::new("public", "parent");
    let child = ObjectId::new("public", "child");
    let mut cache = synced_cache();
    cache.search_path.clear();
    let mut parent_relation = table(parent.clone(), &["id"]);
    parent_relation.partition_type = Some("RANGE".into());
    let mut child_relation = table(child.clone(), &["id"]);
    child_relation.partition_bound = Some("FOR VALUES FROM (0) TO (10)".into());
    cache.insert_baseline(parent.clone(), parent_relation);
    cache.insert_baseline(child.clone(), child_relation);
    cache.inheritances.push(InheritanceCache {
        child,
        parent,
        sequence: 1,
        is_partition: true,
        detach_pending: true,
    });
    assert!(DbCacheVersioned::current(cache).into_cache().is_ok());
}

#[test]
fn current_cache_accepts_partition_identity_inherited_through_nested_partitions() {
    let root = ObjectId::new("public", "events");
    let middle = ObjectId::new("public", "events_2026");
    let leaf = ObjectId::new("public", "events_2026_01");
    let sequence_id = ObjectId::new("public", "events_id_seq");
    let mut cache = synced_cache();
    cache.search_path.clear();

    for id in [&root, &middle, &leaf] {
        let mut relation = table(id.clone(), &["id"]);
        relation.identity_columns.insert(
            "id".to_string(),
            crate::_internal::model::relation::IdentityGeneration::Always,
        );
        cache.insert_baseline(id.clone(), relation);
    }
    cache.sequences.insert(
        sequence_id.clone(),
        SequenceState {
            id: sequence_id,
            owner: ObjectId::new("", "postgres"),
            owned_by: Some((root.clone(), "id".to_string())),
            kind: SequenceKind::Identity,
            parameters: Default::default(),
            runtime: crate::_internal::model::sequence::SequenceRuntime::unknown(),
            runtime_exact: false,
            generation: 0,
        },
    );
    cache.inheritances.push(InheritanceCache {
        child: middle.clone(),
        parent: root.clone(),
        sequence: 1,
        is_partition: true,
        detach_pending: false,
    });
    cache.inheritances.push(InheritanceCache {
        child: leaf.clone(),
        parent: middle.clone(),
        sequence: 1,
        is_partition: true,
        detach_pending: false,
    });

    assert!(cache.validate_semantics().is_ok());
}

#[test]
fn current_cache_rejects_identity_without_owned_sequence_on_non_partition() {
    let id = ObjectId::new("public", "items");
    let mut cache = synced_cache();
    cache.search_path.clear();
    let mut relation = table(id.clone(), &["id"]);
    relation.identity_columns.insert(
        "id".to_string(),
        crate::_internal::model::relation::IdentityGeneration::Always,
    );
    cache.insert_baseline(id, relation);

    let error = cache.validate_semantics().unwrap_err();
    assert!(
        error.contains("must have exactly one owned identity sequence"),
        "{error}"
    );
}

#[test]
fn current_cache_rejects_cross_catalog_contradictions() {
    let mut missing_search_schema = synced_cache();
    missing_search_schema.schemas.insert(
        "app".to_string(),
        SchemaState {
            name: "app".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    assert!(
        missing_search_schema
            .validate_semantics()
            .unwrap_err()
            .contains("search path references missing schema 'public'")
    );

    let mut missing_sequence_owner = synced_cache();
    let sequence_id = ObjectId::new("public", "items_id_seq");
    missing_sequence_owner.sequences.insert(
        sequence_id.clone(),
        SequenceState {
            id: sequence_id,
            owner: ObjectId::new("", "postgres"),
            owned_by: Some((ObjectId::new("public", "items"), "id".to_string())),
            kind: crate::_internal::model::sequence::SequenceKind::Owned,
            parameters: Default::default(),
            runtime: crate::_internal::model::sequence::SequenceRuntime::unknown(),
            runtime_exact: false,
            generation: 0,
        },
    );
    assert!(
        missing_sequence_owner
            .validate_semantics()
            .unwrap_err()
            .contains("ownership references missing relation 'public.items'")
    );

    let mut cross_schema_sequence_owner = synced_cache();
    let table_id = ObjectId::new("public", "items");
    cross_schema_sequence_owner.insert_baseline(table_id.clone(), table(table_id, &["id"]));
    cross_schema_sequence_owner.sequences.insert(
        ObjectId::new("archive", "items_id_seq"),
        SequenceState {
            id: ObjectId::new("archive", "items_id_seq"),
            owner: ObjectId::new("", "postgres"),
            owned_by: Some((ObjectId::new("public", "items"), "id".to_string())),
            kind: crate::_internal::model::sequence::SequenceKind::Owned,
            parameters: Default::default(),
            runtime: crate::_internal::model::sequence::SequenceRuntime::unknown(),
            runtime_exact: false,
            generation: 0,
        },
    );
    assert!(
        cross_schema_sequence_owner
            .validate_semantics()
            .unwrap_err()
            .contains("must be in the same schema as owning table")
    );

    let mut missing_membership_role = synced_cache();
    let role_id = ObjectId::new("", "member");
    missing_membership_role.roles.insert(
        role_id.clone(),
        RoleState {
            id: role_id,
            can_login: true,
            is_superuser: false,
            inherits: true,
            member_of: vec![ObjectId::new("", "missing")],
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );
    assert!(
        missing_membership_role
            .validate_semantics()
            .unwrap_err()
            .contains("membership references missing role")
    );

    let mut invalid_view_dependency = synced_cache();
    invalid_view_dependency
        .dependencies
        .push(ViewDependencyCache {
            dependent: ObjectId::new("public", "view"),
            referenced: ObjectId::new("public", "missing"),
            referenced_column: None,
        });
    assert!(
        invalid_view_dependency
            .validate_semantics()
            .unwrap_err()
            .contains("references a missing relation")
    );
}

#[test]
fn current_cache_validates_extension_membership_and_configuration_tables() {
    let mut cache = synced_cache();
    cache.extensions.insert(
        "hstore".to_string(),
        ExtensionState {
            name: "hstore".to_string(),
            schema: Some("public".to_string()),
            version: Some("1.8".to_string()),
            relocatable: Some(true),
            owner: ObjectId::new("", "postgres"),
            members: [
                crate::_internal::model::extension::ExtensionMember {
                    kind: crate::_internal::model::extension::ExtensionMemberKind::Type,
                    id: ObjectId::new("public", "hstore"),
                },
                crate::_internal::model::extension::ExtensionMember {
                    kind: crate::_internal::model::extension::ExtensionMemberKind::Routine,
                    id: ObjectId::new("public", "hstore(record)"),
                },
            ]
            .into_iter()
            .collect(),
            members_complete: true,
            config_tables: vec![crate::_internal::model::extension::ExtensionConfigTable {
                table: ObjectId::new("public", "hstore_config"),
                condition: Some("id > 0".to_string()),
            }],
            generation: 0,
        },
    );
    cache.validate_semantics().unwrap();
}

#[test]
fn current_cache_rejects_extension_member_with_empty_identity() {
    let mut cache = synced_cache();
    cache.extensions.insert(
        "hstore".to_string(),
        ExtensionState {
            name: "hstore".to_string(),
            schema: None,
            version: None,
            relocatable: None,
            owner: ObjectId::new("", "postgres"),
            members: [crate::_internal::model::extension::ExtensionMember {
                kind: crate::_internal::model::extension::ExtensionMemberKind::Type,
                id: ObjectId::new("", ""),
            }]
            .into_iter()
            .collect(),
            members_complete: true,
            config_tables: Vec::new(),
            generation: 0,
        },
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("empty object name")
    );
}

#[test]
fn v12_0_and_v12_1_caches_coexist_under_major_v12_while_older_versions_fail() {
    use crate::_internal::analysis::facts::CastContextFact;
    use crate::_internal::model::cast::{CastCatalogue, CastEntry, CastEntryMethod};

    let mut cache = synced_cache();
    let func_id = ObjectId::new("public", "fn_cast(public.src_t)");
    cache.functions.insert(
        func_id.clone(),
        crate::_internal::model::function::FunctionState::with_inputs(
            func_id.clone(),
            crate::_internal::model::function::RoutineKind::Function,
            vec!["public.src_t".to_string()],
        ),
    );
    let mut casts = CastCatalogue::fallback();
    casts.insert_cast(CastEntry {
        source: "public.src_t".to_string(),
        target: "public.dst_t".to_string(),
        context: CastContextFact::Assignment,
        method: CastEntryMethod::WithFunction(Some(func_id.clone())),
    });
    cache.casts = Some(casts);

    let config = bincode::config::standard().with_variable_int_encoding();

    // V14 preserves full typed CastEntry records natively in CastCatalogue.
    let v14 = DbCacheVersioned::current(cache);
    assert_eq!(v14.format_version(), 15);
    assert_eq!(v14.minor_version(), 0);
    let bytes_14 = bincode::serde::encode_to_vec(&v14, config).unwrap();
    let decoded_14: DbCacheVersioned = bincode::serde::decode_from_slice(&bytes_14, config)
        .unwrap()
        .0;
    assert_eq!(decoded_14.format_version(), 15);
    assert_eq!(decoded_14.minor_version(), 0);
    let hydrated_14 = decoded_14.into_cache().expect("V14 must decode cleanly");
    let hydrated_casts = hydrated_14.casts.as_ref().unwrap();
    assert!(hydrated_casts.coerces_implicitly("smallint", "integer"));
    assert!(hydrated_casts.has_cast("public.src_t", "public.dst_t"));
    assert!(
        hydrated_casts.has_full_cast_coverage(),
        "V13 cache must report full cast coverage"
    );
    assert_eq!(
        hydrated_casts.casts_using_function(&func_id),
        vec![("public.src_t".to_string(), "public.dst_t".to_string())]
    );
}

#[test]
fn v12_1_validates_extension_casts_against_base_implicit_map_and_preserves_routine_dependencies() {
    use crate::_internal::analysis::facts::CastContextFact;
    use crate::_internal::model::cast::{CastCatalogue, CastEntry, CastEntryMethod};

    // C1: empty V12.1 extension still marks full_coverage = true after encode/decode when base implicit map is empty
    let mut empty_cache = synced_cache();
    empty_cache.casts = Some(CastCatalogue::from_entries(Vec::new()));
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded_empty =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(empty_cache), config).unwrap();
    let (decoded_empty_ver, _): (DbCacheVersioned, _) =
        bincode::serde::decode_from_slice(&encoded_empty, config).unwrap();
    let decoded_empty = decoded_empty_ver
        .into_cache()
        .expect("empty V12.1 cast catalogue must validate");
    assert!(
        decoded_empty
            .casts
            .as_ref()
            .unwrap()
            .has_full_cast_coverage()
    );

    // C2: cast entry with invalid cast function identity must fail validation
    let mut bad_fn_cast = synced_cache();
    bad_fn_cast.casts = Some(CastCatalogue::from_entries(vec![CastEntry {
        source: "smallint".to_string(),
        target: "integer".to_string(),
        context: CastContextFact::Explicit,
        method: CastEntryMethod::WithFunction(Some(ObjectId::new("", "bad_fn"))),
    }]));
    let err = DbCacheVersioned::current(bad_fn_cast)
        .into_cache()
        .unwrap_err();
    assert!(
        err.contains("invalid cast function identity"),
        "expected invalid cast function identity error, got: {err}"
    );

    // F4: routine_dependencies round-trip through CacheExtensionV12_1
    let mut dep_cache = synced_cache();
    let tbl_id = ObjectId::new("public", "t");
    dep_cache
        .relations
        .insert(tbl_id.clone(), table(tbl_id.clone(), &["a"]));
    let fn_id = ObjectId::new("public", "uses_ta()");
    dep_cache.functions.insert(
        fn_id.clone(),
        crate::_internal::model::function::FunctionState::with_inputs(
            fn_id.clone(),
            crate::_internal::model::function::RoutineKind::Function,
            Vec::new(),
        ),
    );
    let dep_entry = RoutineDependencyCache {
        dependent: fn_id,
        target: RoutineDependencyTarget::Relation {
            relation: tbl_id,
            column: Some("a".to_string()),
        },
    };
    dep_cache.routine_dependencies.push(dep_entry.clone());
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(dep_cache), config).unwrap();
    let (decoded_ver, _): (DbCacheVersioned, _) =
        bincode::serde::decode_from_slice(&encoded, config).unwrap();
    let hydrated = decoded_ver.into_cache().unwrap();
    assert_eq!(hydrated.routine_dependencies, vec![dep_entry]);
}

#[test]
fn v12_4_extension_roundtrips_replication_metadata_and_server_timezone() {
    let mut cache = synced_cache();
    cache.publications.insert(
        "pub_orders".to_string(),
        crate::_internal::model::replication::PublicationState {
            name: "pub_orders".to_string(),
            owner: Some("postgres".to_string()),
            scope: crate::_internal::analysis::facts::PublicationScope::Explicit(Vec::new()),
            params: Vec::new(),
            generation: 0,
            all_sequences: false,
        },
    );
    cache.subscriptions.insert(
        "sub_orders".to_string(),
        crate::_internal::model::replication::SubscriptionState {
            name: "sub_orders".to_string(),
            owner: Some("postgres".to_string()),
            connection: crate::_internal::analysis::facts::ConnectionTarget::Redacted,
            publications: vec!["pub_orders".to_string()],
            params: None,
            enabled: true,
            slot_name: Some("sub_orders".to_string()),
            generation: 0,
        },
    );
    cache.publication_rel_columns.insert(
        ("pub_orders".to_string(), ObjectId::new("public", "orders")),
        ["id".to_string(), "tenant_id".to_string()]
            .into_iter()
            .collect(),
    );
    cache
        .logical_replication_slots
        .push(LogicalReplicationSlotCache {
            slot_name: "sub_orders".to_string(),
            plugin: "pgoutput".to_string(),
            slot_type: "logical".to_string(),
            database: Some("app".to_string()),
            temporary: false,
            active: true,
            restart_lsn: Some("0/1500000".to_string()),
            confirmed_flush_lsn: Some("0/1500080".to_string()),
        });
    cache.subscription_relations.insert(
        "sub_orders".to_string(),
        vec![SubscriptionRelCache {
            relation: ObjectId::new("public", "orders"),
            state: "r".to_string(),
        }],
    );
    cache.server_timezone_is_utc = Some(true);
    cache.capability_bits = CAPABILITY_PUB_REL_COLUMNS
        | CAPABILITY_LOGICAL_SLOTS
        | CAPABILITY_SUB_RELS
        | CAPABILITY_SERVER_TIMEZONE;

    let versioned = DbCacheVersioned::current(cache);
    assert_eq!(versioned.format_version(), 15);
    assert_eq!(versioned.minor_version(), 0);
    let config = bincode::config::standard().with_variable_int_encoding();
    let bytes = bincode::serde::encode_to_vec(&versioned, config).unwrap();
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&bytes, config).unwrap().0;
    let hydrated_cache = decoded.into_cache().expect("V12.4 must decode cleanly");
    assert_eq!(hydrated_cache.server_timezone_is_utc, Some(true));
    assert_eq!(
        hydrated_cache.capability_bits,
        CAPABILITY_PUB_REL_COLUMNS
            | CAPABILITY_LOGICAL_SLOTS
            | CAPABILITY_SUB_RELS
            | CAPABILITY_SERVER_TIMEZONE
    );
    assert_eq!(hydrated_cache.logical_replication_slots.len(), 1);
    assert_eq!(hydrated_cache.subscription_relations.len(), 1);
    assert!(
        hydrated_cache
            .publication_rel_columns
            .contains_key(&("pub_orders".to_string(), ObjectId::new("public", "orders")))
    );
}

#[test]
fn v12_4_validation_rejects_malformed_entries() {
    let mut cache = synced_cache();
    cache.publication_rel_columns.insert(
        ("".to_string(), ObjectId::new("public", "t")),
        ["a".to_string()].into_iter().collect(),
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("publication_rel_columns")
    );

    let mut cache = synced_cache();
    cache.publication_rel_columns.insert(
        ("pub_t".to_string(), ObjectId::new("public", "t")),
        BTreeSet::new(),
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("publication_rel_columns")
    );

    let mut cache = synced_cache();
    cache
        .logical_replication_slots
        .push(LogicalReplicationSlotCache {
            slot_name: "".to_string(),
            plugin: "pgoutput".to_string(),
            slot_type: "logical".to_string(),
            database: None,
            temporary: false,
            active: false,
            restart_lsn: None,
            confirmed_flush_lsn: None,
        });
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("logical_replication_slots")
    );

    let mut cache = synced_cache();
    cache.subscription_relations.insert(
        "sub_t".to_string(),
        vec![SubscriptionRelCache {
            relation: ObjectId::new("public", "t"),
            state: "".to_string(),
        }],
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("subscription_relations")
    );
}

#[test]
fn v12_4_validation_enforces_cross_refs_uniqueness_enums_and_capability_bits() {
    // Unknown publication reference
    let mut cache = synced_cache();
    cache.capability_bits |= CAPABILITY_PUB_REL_COLUMNS;
    cache.publication_rel_columns.insert(
        ("missing_pub".to_string(), ObjectId::new("public", "t")),
        ["id".to_string()].into_iter().collect(),
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("unknown publication")
    );

    // Non-logical slot_type
    let mut cache = synced_cache();
    cache.capability_bits |= CAPABILITY_LOGICAL_SLOTS;
    cache
        .logical_replication_slots
        .push(LogicalReplicationSlotCache {
            slot_name: "phys_slot".to_string(),
            plugin: "pgoutput".to_string(),
            slot_type: "physical".to_string(),
            database: None,
            temporary: false,
            active: true,
            restart_lsn: None,
            confirmed_flush_lsn: None,
        });
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("non-logical slot_type")
    );

    // Duplicate slot_name
    let mut cache = synced_cache();
    cache.capability_bits |= CAPABILITY_LOGICAL_SLOTS;
    for _ in 0..2 {
        cache
            .logical_replication_slots
            .push(LogicalReplicationSlotCache {
                slot_name: "dup_slot".to_string(),
                plugin: "pgoutput".to_string(),
                slot_type: "logical".to_string(),
                database: None,
                temporary: false,
                active: true,
                restart_lsn: None,
                confirmed_flush_lsn: None,
            });
    }
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("duplicate slot_name")
    );

    // Invalid srsubstate enum
    let mut cache = synced_cache();
    cache.capability_bits |= CAPABILITY_SUB_RELS;
    cache.subscriptions.insert(
        "sub_t".to_string(),
        crate::_internal::model::replication::SubscriptionState {
            name: "sub_t".to_string(),
            owner: Some("postgres".to_string()),
            connection: crate::_internal::analysis::facts::ConnectionTarget::Redacted,
            publications: vec!["pub_t".to_string()],
            params: None,
            enabled: true,
            slot_name: Some("sub_t".to_string()),
            generation: 0,
        },
    );
    cache.subscription_relations.insert(
        "sub_t".to_string(),
        vec![SubscriptionRelCache {
            relation: ObjectId::new("public", "t"),
            state: "x".to_string(),
        }],
    );
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("invalid sync state")
    );

    // Capability bit missing when server_timezone_is_utc is set
    let mut cache = synced_cache();
    cache.server_timezone_is_utc = Some(true);
    assert!(
        cache
            .validate_semantics()
            .unwrap_err()
            .contains("CAPABILITY_SERVER_TIMEZONE")
    );
}

#[test]
fn utc_timezone_detector_covers_pg_14_to_18_fixed_utc_forms() {
    use crate::_internal::ast::visitor::AstVisitor;
    for tz in [
        "UTC",
        "Etc/UTC",
        "Etc/GMT0",
        "Etc/GMT+0",
        "Etc/GMT-0",
        "Etc/UCT",
        "Etc/Universal",
        "Etc/Zulu",
        "Etc/Greenwich",
        "Greenwich",
        "UTC0",
        "posix/UTC",
        "posix/Etc/UTC",
        "posix/GMT",
        "00:00:00",
        "+00:00:00",
        "-00:00:00",
        "<+00>-00",
        "<-00>+00",
        "+ 0",
        "0.0",
        "INTERVAL '0' HOUR TO MINUTE",
        "\"UTC\"",
    ] {
        assert!(
            AstVisitor::is_utc_timezone(tz),
            "expected '{tz}' to be recognized as UTC"
        );
    }
    for tz in [
        "America/New_York",
        "Asia/Kolkata",
        "+05:30",
        "-04:00",
        "INTERVAL '1' HOUR",
    ] {
        assert!(
            !AstVisitor::is_utc_timezone(tz),
            "expected '{tz}' NOT to be recognized as UTC"
        );
    }
}

#[test]
fn v12_5_column_stats_roundtrip_and_validation() {
    use crate::_internal::model::column::{Column, ColumnStatsCache};
    let mut cache = synced_cache();
    let rel_id = ObjectId::new("public", "events");
    let mut rel = RelationState::new(
        rel_id.clone(),
        ObjectId::new("", "postgres"),
        0,
        Some(100),
        RelationKind::Table,
        crate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    rel.columns.push(Column::migration_created(
        "id".to_string(),
        Some("bigint".to_string()),
        false,
        None,
    ));
    rel.columns_complete = true;
    rel.column_stats.insert(
        "id".to_string(),
        ColumnStatsCache {
            null_frac: Some(0.0),
            n_distinct: Some(-1.0),
            most_common_vals: vec!["1".to_string()],
            most_common_freqs: vec![0.25],
            histogram_bounds: vec!["1".to_string(), "100".to_string()],
        },
    );
    cache.relations.insert(rel_id.clone(), rel);
    cache.capability_bits |= CAPABILITY_COLUMN_STATS;

    let versioned = DbCacheVersioned::current(cache.clone());
    assert_eq!(versioned.format_version(), 15);
    assert_eq!(versioned.minor_version(), 0);
    let config = bincode::config::standard().with_variable_int_encoding();
    let bytes = bincode::serde::encode_to_vec(&versioned, config).unwrap();
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&bytes, config).unwrap().0;
    let hydrated = decoded.into_cache().expect("V13 must decode cleanly");
    let stats = hydrated
        .relations
        .get(&rel_id)
        .and_then(|r| r.column_stats.get("id"))
        .expect("id column stats must roundtrip");
    assert_eq!(stats.null_frac, Some(0.0));
    assert_eq!(stats.n_distinct, Some(-1.0));
    assert_eq!(stats.histogram_bounds, vec!["1", "100"]);

    // Missing CAPABILITY_COLUMN_STATS bit must fail validation.
    let mut missing_cap = cache.clone();
    missing_cap.capability_bits &= !CAPABILITY_COLUMN_STATS;
    assert!(
        missing_cap
            .validate_semantics()
            .unwrap_err()
            .contains("CAPABILITY_COLUMN_STATS")
    );

    // Invalid null_frac (> 1.0) must fail validation.
    let mut bad_nf = cache.clone();
    bad_nf
        .relations
        .get_mut(&rel_id)
        .unwrap()
        .column_stats
        .get_mut("id")
        .unwrap()
        .null_frac = Some(1.5);
    assert!(
        bad_nf
            .validate_semantics()
            .unwrap_err()
            .contains("null_frac")
    );

    // Mismatched MCV lengths must fail validation.
    let mut bad_mcv = cache.clone();
    bad_mcv
        .relations
        .get_mut(&rel_id)
        .unwrap()
        .column_stats
        .get_mut("id")
        .unwrap()
        .most_common_freqs
        .clear();
    assert!(
        bad_mcv
            .validate_semantics()
            .unwrap_err()
            .contains("mismatched MCV")
    );

    // Negative zero (-0.0_f32) must be rejected by validation and normalized by canonicalize().
    let mut neg_zero = cache.clone();
    let neg_stats = neg_zero
        .relations
        .get_mut(&rel_id)
        .unwrap()
        .column_stats
        .get_mut("id")
        .unwrap();
    neg_stats.null_frac = Some(-0.0_f32);
    assert!(
        neg_zero
            .validate_semantics()
            .unwrap_err()
            .contains("null_frac")
    );
    neg_zero
        .relations
        .get_mut(&rel_id)
        .unwrap()
        .column_stats
        .get_mut("id")
        .unwrap()
        .canonicalize();
    assert!(neg_zero.validate_semantics().is_ok());

    let mut neg_mcv = cache.clone();
    neg_mcv
        .relations
        .get_mut(&rel_id)
        .unwrap()
        .column_stats
        .get_mut("id")
        .unwrap()
        .most_common_freqs = vec![-0.0_f32];
    assert!(
        neg_mcv
            .validate_semantics()
            .unwrap_err()
            .contains("MCV frequency")
    );

    // Unknown column in column_stats must fail validation.
    let mut unknown_col = cache.clone();
    unknown_col
        .relations
        .get_mut(&rel_id)
        .unwrap()
        .column_stats
        .insert(
            "ghost_col".to_string(),
            ColumnStatsCache {
                null_frac: Some(0.0),
                ..Default::default()
            },
        );
    assert!(
        unknown_col
            .validate_semantics()
            .unwrap_err()
            .contains("unknown column")
    );
}

#[test]
fn v13_wire_serialization_is_byte_deterministic_across_roundtrips() {
    use crate::_internal::model::column::{Column, ColumnStatsCache};
    use crate::_internal::model::relation::Privilege;

    let mut cache = synced_cache();
    cache.capability_bits = CAPABILITY_COLUMN_STATS | CAPABILITY_SERVER_TIMEZONE;
    cache.server_timezone_is_utc = Some(true);
    let postgres = ObjectId::new("", "postgres");
    let role_a = ObjectId::new("", "role_a");
    let role_b = ObjectId::new("", "role_b");
    for role in [&postgres, &role_a, &role_b] {
        cache.roles.insert(
            role.clone(),
            RoleState {
                id: role.clone(),
                is_superuser: false,
                can_login: true,
                inherits: true,
                member_of: Vec::new(),
                can_administer_membership: Vec::new(),
                can_inherit_from: Vec::new(),
                can_set_role_to: Vec::new(),
            },
        );
    }

    for table_name in ["zeta", "alpha", "mu", "beta"] {
        let rel_id = ObjectId::new("public", table_name);
        let mut rel = RelationState::new(
            rel_id.clone(),
            ObjectId::new("", "postgres"),
            0,
            Some(500),
            RelationKind::Table,
            crate::_internal::model::relation::Persistence::Permanent,
            0,
        );
        rel.columns.push(Column::migration_created(
            "id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ));
        rel.columns_complete = true;
        rel.triggers.insert("trg_z".to_string());
        rel.triggers.insert("trg_a".to_string());
        rel.policies.insert("pol_b".to_string());
        rel.policies.insert("pol_a".to_string());
        rel.on_delete_cascade_fks.insert("fk_b".to_string());
        rel.on_delete_cascade_fks.insert("fk_a".to_string());
        rel.privileges.grant(
            role_a.clone(),
            [Privilege::Select, Privilege::Insert, Privilege::Update]
                .into_iter()
                .collect(),
        );
        rel.privileges.grant(
            role_b.clone(),
            [Privilege::Delete, Privilege::Select].into_iter().collect(),
        );
        rel.column_stats.insert(
            "id".to_string(),
            ColumnStatsCache {
                null_frac: Some(0.0),
                n_distinct: Some(-1.0),
                most_common_vals: vec!["1".to_string()],
                most_common_freqs: vec![0.1],
                histogram_bounds: vec!["1".to_string(), "500".to_string()],
            },
        );
        cache.relations.insert(rel_id, rel);
    }

    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded_first =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(cache), config).unwrap();
    for _ in 0..8 {
        let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&encoded_first, config)
            .unwrap()
            .0;
        let hydrated = decoded.into_cache().expect("V13 roundtrip must validate");
        let reencoded =
            bincode::serde::encode_to_vec(DbCacheVersioned::current(hydrated), config).unwrap();
        assert_eq!(
            encoded_first, reencoded,
            "V13 wire encoding must be byte-identical across HashMap/HashSet re-hydrations"
        );
    }
}

#[test]
fn adversarial_bincode_payloads_fail_closed_under_decode_limit() {
    let config = bincode::config::standard()
        .with_variable_int_encoding()
        .with_limit::<{ 1024 * 1024 }>();

    // 1. Truncated payload mid-struct
    let valid =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(synced_cache()), config).unwrap();
    let truncated = &valid[..valid.len() / 2];
    assert!(
        bincode::serde::decode_from_slice::<DbCacheVersioned, _>(truncated, config).is_err(),
        "truncated V13 payload must fail decode"
    );

    // 2. Decode size limit enforcement (OOM / allocation bomb guard)
    assert!(
        bincode::serde::decode_from_slice::<DbCacheVersioned, _>(&valid, config).is_ok(),
        "valid V13 payload must decode within default limit"
    );
    let tiny_limit_config = bincode::config::standard()
        .with_little_endian()
        .with_variable_int_encoding()
        .with_limit::<16>();
    assert!(
        matches!(
            bincode::serde::decode_from_slice::<DbCacheVersioned, _>(&valid, tiny_limit_config),
            Err(bincode::error::DecodeError::LimitExceeded)
        ),
        "payload exceeding decode limit must fail with DecodeError::LimitExceeded"
    );

    // 3. Unknown future enum discriminant
    let unknown_variant = vec![250u8, 0, 0, 0];
    assert!(
        bincode::serde::decode_from_slice::<DbCacheVersioned, _>(&unknown_variant, config).is_err(),
        "unknown enum discriminant must fail decode"
    );
}

#[test]
fn validate_semantics_allows_omitted_subscriptions_coverage_when_empty() {
    let mut cache = synced_cache();
    let mut builder = CatalogCoverageBuilder::from_sync_scope(None);
    for family in CatalogFamily::ALL {
        if *family != CatalogFamily::Subscriptions {
            builder.record(*family);
        }
    }
    cache.coverage = builder.finish();
    cache.subscriptions.clear();
    assert!(
        cache.validate_semantics().is_ok(),
        "restricted-role sync without pg_subscription privilege must pass semantic validation when subscriptions is empty"
    );

    cache.subscriptions.insert(
        "sub_a".to_string(),
        crate::_internal::model::replication::SubscriptionState {
            name: "sub_a".to_string(),
            owner: Some("postgres".to_string()),
            enabled: true,
            slot_name: Some("sub_a".to_string()),
            publications: vec!["pub_a".to_string()],
            connection: crate::_internal::analysis::facts::ConnectionTarget::Redacted,
            params: Default::default(),
            generation: 0,
        },
    );
    assert!(
        cache.validate_semantics().is_err(),
        "populated subscriptions without Subscriptions coverage must fail validation"
    );
}

#[test]
fn validate_semantics_rejects_nan_infinity_and_negative_zero_n_distinct() {
    use crate::_internal::model::column::{Column, ColumnStatsCache};
    use crate::_internal::model::relation::Persistence;

    let mut base = synced_cache();
    base.capability_bits |= CAPABILITY_COLUMN_STATS;
    let rel_id = ObjectId::new("public", "items");
    let mut rel = RelationState::new(
        rel_id.clone(),
        ObjectId::new("public", "postgres"),
        0,
        Some(100),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    rel.columns.push(Column::migration_created(
        "val".to_string(),
        Some("integer".to_string()),
        false,
        None,
    ));
    rel.columns_complete = true;
    base.relations.insert(rel_id.clone(), rel);

    for bad_stats in [
        ColumnStatsCache {
            null_frac: Some(f32::NAN),
            ..Default::default()
        },
        ColumnStatsCache {
            null_frac: Some(f32::INFINITY),
            ..Default::default()
        },
        ColumnStatsCache {
            n_distinct: Some(f32::NEG_INFINITY),
            ..Default::default()
        },
        ColumnStatsCache {
            n_distinct: Some(-0.0_f32),
            ..Default::default()
        },
        ColumnStatsCache {
            most_common_vals: vec!["1".to_string()],
            most_common_freqs: vec![f32::NAN],
            ..Default::default()
        },
    ] {
        let mut candidate = base.clone();
        candidate
            .relations
            .get_mut(&rel_id)
            .unwrap()
            .column_stats
            .insert("val".to_string(), bad_stats);
        assert!(
            candidate.validate_semantics().is_err(),
            "non-finite or -0.0 column_stats must fail semantic validation"
        );
    }
}

#[cfg(feature = "cache-io")]
#[test]
fn adversarial_zstd_trailing_bytes_and_decompression_limit_fail_closed() {
    use crate::api::{Baseline, Config};
    let dir = tempfile::tempdir().unwrap();

    // 1. Trailing garbage bytes after valid bincode payload inside zstd frame.
    let bincode_cfg = bincode::config::standard().with_variable_int_encoding();
    let mut raw = Vec::from(CACHE_MAGIC);
    raw.extend_from_slice(
        &bincode::serde::encode_to_vec(DbCacheVersioned::current(synced_cache()), bincode_cfg)
            .unwrap(),
    );
    raw.extend_from_slice(b"TRAILING_GARBAGE");
    let compressed = zstd::stream::encode_all(raw.as_slice(), 1).unwrap();
    let trailing_path = dir.path().join("trailing.cache");
    std::fs::write(&trailing_path, compressed).unwrap();
    let err = Baseline::load(&trailing_path, &Config::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("trailing") || err.contains("corrupt") || err.contains("Failed"),
        "trailing bytes must fail closed, got: {err}"
    );

    // 2. Zstd decompression bomb exceeding MAX_CACHE_DECODE_BYTES (256 MiB).
    let bomb_path = dir.path().join("bomb.cache");
    {
        let file = std::fs::File::create(&bomb_path).unwrap();
        let mut encoder = zstd::stream::write::Encoder::new(file, 1).unwrap();
        std::io::Write::write_all(&mut encoder, CACHE_MAGIC).unwrap();
        let mut header = vec![17u8, 252u8];
        header.extend_from_slice(&(260u32 * 1024 * 1024).to_le_bytes());
        std::io::Write::write_all(&mut encoder, &header).unwrap();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..260 {
            std::io::Write::write_all(&mut encoder, &chunk).unwrap();
        }
        encoder.finish().unwrap();
    }
    let err = Baseline::load(&bomb_path, &Config::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("maximum")
            || err.contains("256")
            || err.contains("exceed")
            || err.contains("limit")
            || err.contains("decode")
            || err.contains("corrupt"),
        "zstd payload exceeding 256 MiB must fail closed, got: {err}"
    );
}

#[test]
fn validate_semantics_allows_foreign_table_check_and_not_null_constraints() {
    let mut cache = synced_cache();
    let ft_id = ObjectId::new("public", "remote_events");
    let mut rel = table(ft_id.clone(), &["id"]);
    rel.kind = RelationKind::ForeignTable;
    cache.relations.insert(ft_id.clone(), rel);
    cache.constraints.push(ConstraintState {
        table_id: ft_id.clone(),
        name: "remote_events_id_check".to_string(),
        kind: ConstraintKind::Check,
        validated: true,
        enforced: true,
        definition: Some("CHECK ((id > 0))".to_string()),
        backing_index: None,
    });
    cache.constraints.push(ConstraintState {
        table_id: ft_id,
        name: "remote_events_id_not_null".to_string(),
        kind: ConstraintKind::NotNull,
        validated: true,
        enforced: true,
        definition: None,
        backing_index: None,
    });
    assert!(
        cache.validate_semantics().is_ok(),
        "foreign table CHECK and NOT NULL constraints must validate cleanly: {:?}",
        cache.validate_semantics()
    );
}

#[test]
fn validate_semantics_preserves_mixed_case_publication_columns_and_scoped_cross_schema_refs() {
    use crate::_internal::analysis::facts::{PublicationObjectFact, PublicationScope};
    use crate::_internal::ast::identifiers::{Ident, QualifiedName};
    use crate::_internal::model::replication::PublicationState;

    let scope = vec!["app".to_string()];
    let mut cache = DbCache::new();
    cache.metadata.schemas = Some(scope.clone());
    cache.search_path = scope.clone();
    cache.coverage = fully_covering(Some(&scope));
    cache.schemas.insert(
        "app".to_string(),
        crate::_internal::model::schema::SchemaState {
            name: "app".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );

    let tbl_id = ObjectId::new("app", "typed_items");
    let mut tbl = table(tbl_id.clone(), &["Id", "id"]);
    tbl.of_type = Some(ObjectId::new("shared_types", "item_row"));
    cache.relations.insert(tbl_id, tbl);

    cache.publications.insert(
        "p_case".to_string(),
        PublicationState {
            name: "p_case".to_string(),
            owner: None,
            scope: PublicationScope::Explicit(vec![PublicationObjectFact::Table {
                name: QualifiedName::new(
                    Some(Ident::new("app", false)),
                    Ident::new("typed_items", false),
                ),
                only: false,
                include_partitions: false,
                columns: Some(vec!["Id".to_string(), "id".to_string()]),
                row_filter: None,
            }]),
            params: Vec::new(),
            generation: 0,
            all_sequences: false,
        },
    );

    assert!(
        cache.validate_semantics().is_ok(),
        "mixed-case publication columns and out-of-scope OF type must validate cleanly: {:?}",
        cache.validate_semantics()
    );
}

#[test]
fn v14_cluster_objects_and_non_table_privileges_roundtrip() {
    use crate::_internal::model::relation::{Privilege, PrivilegeMatrix};

    let mut cache = DbCache::new();
    cache.coverage = fully_covering(None);
    cache.capability_bits |= CAPABILITY_ACCESS_METHODS
        | CAPABILITY_TABLESPACES
        | CAPABILITY_EVENT_TRIGGERS
        | CAPABILITY_DEFAULT_ACLS
        | CAPABILITY_NON_TABLE_PRIVILEGES;

    let mut ams = std::collections::BTreeMap::new();
    ams.insert(
        "orioledb".to_string(),
        AccessMethodCache {
            name: "orioledb".to_string(),
            kind: AccessMethodKind::Table,
            handler: Some(ObjectId::new("public", "orioledb_tableam_handler")),
        },
    );
    cache.access_methods = Some(ams);

    let mut tbs = std::collections::BTreeMap::new();
    tbs.insert(
        "fast_ssd".to_string(),
        TablespaceCache {
            name: "fast_ssd".to_string(),
            owner: Some("postgres".to_string()),
        },
    );
    cache.tablespaces = Some(tbs);

    let mut evts = std::collections::BTreeMap::new();
    evts.insert(
        "audit_ddl".to_string(),
        EventTriggerCache {
            name: "audit_ddl".to_string(),
            event: "ddl_command_end".to_string(),
            function_id: ObjectId::new("public", "on_ddl_end()"),
            owner: Some("postgres".to_string()),
            enabled: 'O',
        },
    );
    cache.event_triggers = Some(evts);

    cache.default_acls = Some(vec![DefaultAclCache {
        role: "postgres".to_string(),
        schema: Some("public".to_string()),
        objtype: 'r',
        grantee: "app_reader".to_string(),
        grantor: "postgres".to_string(),
        privilege: "SELECT".to_string(),
        is_grantable: false,
    }]);

    let grantee = ObjectId::new("", "app_reader");
    let mut schema_matrix = PrivilegeMatrix::default();
    schema_matrix.grant(
        grantee.clone(),
        std::collections::HashSet::from([Privilege::Usage]),
    );
    cache
        .schema_privileges
        .insert("public".to_string(), schema_matrix);

    let mut fn_matrix = PrivilegeMatrix::default();
    fn_matrix.grant(
        grantee.clone(),
        std::collections::HashSet::from([Privilege::Execute]),
    );
    cache
        .function_privileges
        .insert(ObjectId::new("public", "my_fn(integer)"), fn_matrix);

    let mut type_matrix = PrivilegeMatrix::default();
    type_matrix.grant(
        grantee.clone(),
        std::collections::HashSet::from([Privilege::Usage]),
    );
    cache
        .type_privileges
        .insert(ObjectId::new("public", "status_enum"), type_matrix);

    let mut seq_matrix = PrivilegeMatrix::default();
    seq_matrix.grant(
        grantee.clone(),
        std::collections::HashSet::from([Privilege::Usage]),
    );
    cache
        .sequence_privileges
        .insert(ObjectId::new("public", "orders_id_seq"), seq_matrix);

    let versioned = DbCacheVersioned::current(cache);
    assert_eq!(versioned.format_version(), 15);
    assert_eq!(versioned.minor_version(), 0);

    let cfg = bincode::config::standard().with_variable_int_encoding();
    let encoded = bincode::serde::encode_to_vec(&versioned, cfg).unwrap();
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&encoded, cfg).unwrap().0;
    assert_eq!(decoded.format_version(), 15);
    let hydrated = decoded.into_cache().expect("V14 must decode cleanly");

    assert_eq!(
        hydrated
            .access_methods
            .as_ref()
            .and_then(|m| m.get("orioledb"))
            .map(|a| a.kind),
        Some(AccessMethodKind::Table)
    );
    assert!(
        hydrated
            .tablespaces
            .as_ref()
            .is_some_and(|m| m.contains_key("fast_ssd"))
    );
    assert!(
        hydrated
            .event_triggers
            .as_ref()
            .is_some_and(|m| m.contains_key("audit_ddl"))
    );
    assert_eq!(hydrated.default_acls.as_ref().map(Vec::len), Some(1));
    assert!(
        hydrated
            .schema_privileges
            .get("public")
            .is_some_and(|m| m.has_privilege(&grantee, Privilege::Usage))
    );
    assert!(
        hydrated
            .function_privileges
            .get(&ObjectId::new("public", "my_fn(integer)"))
            .is_some_and(|m| m.has_privilege(&grantee, Privilege::Execute))
    );
    assert!(
        hydrated
            .type_privileges
            .get(&ObjectId::new("public", "status_enum"))
            .is_some_and(|m| m.has_privilege(&grantee, Privilege::Usage))
    );
    assert!(
        hydrated
            .sequence_privileges
            .get(&ObjectId::new("public", "orders_id_seq"))
            .is_some_and(|m| m.has_privilege(&grantee, Privilege::Usage))
    );
}

#[test]
fn v14_validate_semantics_rejects_missing_capability_bits_and_malformed_entries() {
    use crate::_internal::model::relation::{Privilege, PrivilegeMatrix};

    let mut base = DbCache::new();
    base.coverage = fully_covering(None);

    // 1. access_methods without CAPABILITY_ACCESS_METHODS
    let mut bad_am = base.clone();
    bad_am.access_methods = Some(std::collections::BTreeMap::from([(
        "orioledb".to_string(),
        AccessMethodCache {
            name: "orioledb".to_string(),
            kind: AccessMethodKind::Table,
            handler: None,
        },
    )]));
    assert!(bad_am.validate_semantics().is_err());

    // 2. mismatched map key vs entry.name
    let mut mismatch_ts = base.clone();
    mismatch_ts.capability_bits |= CAPABILITY_TABLESPACES;
    mismatch_ts.tablespaces = Some(std::collections::BTreeMap::from([(
        "ts_a".to_string(),
        TablespaceCache {
            name: "ts_b".to_string(),
            owner: None,
        },
    )]));
    assert!(mismatch_ts.validate_semantics().is_err());

    // 3. invalid event trigger enabled char
    let mut bad_evt = base.clone();
    bad_evt.capability_bits |= CAPABILITY_EVENT_TRIGGERS;
    bad_evt.event_triggers = Some(std::collections::BTreeMap::from([(
        "ev1".to_string(),
        EventTriggerCache {
            name: "ev1".to_string(),
            event: "ddl_command_end".to_string(),
            function_id: ObjectId::new("public", "fn()"),
            owner: None,
            enabled: 'X',
        },
    )]));
    assert!(bad_evt.validate_semantics().is_err());

    // 4a. valid 'L' (large objects) default_acl objtype
    let mut large_obj_acl = base.clone();
    large_obj_acl.capability_bits |= CAPABILITY_DEFAULT_ACLS;
    large_obj_acl.default_acls = Some(vec![DefaultAclCache {
        role: "postgres".to_string(),
        schema: None,
        objtype: 'L',
        grantee: "app".to_string(),
        grantor: "postgres".to_string(),
        privilege: "SELECT".to_string(),
        is_grantable: false,
    }]);
    assert!(large_obj_acl.validate_semantics().is_ok());

    // 4b. invalid default_acl objtype
    let mut bad_acl = base.clone();
    bad_acl.capability_bits |= CAPABILITY_DEFAULT_ACLS;
    bad_acl.default_acls = Some(vec![DefaultAclCache {
        role: "postgres".to_string(),
        schema: None,
        objtype: 'Z',
        grantee: "app".to_string(),
        grantor: "postgres".to_string(),
        privilege: "SELECT".to_string(),
        is_grantable: false,
    }]);
    assert!(bad_acl.validate_semantics().is_err());

    // 5. non-table privilege without CAPABILITY_NON_TABLE_PRIVILEGES
    let mut bad_priv = base;
    let mut m = PrivilegeMatrix::default();
    m.grant(
        ObjectId::new("", "app"),
        std::collections::HashSet::from([Privilege::Usage]),
    );
    bad_priv.schema_privileges.insert("public".to_string(), m);
    assert!(bad_priv.validate_semantics().is_err());
}

#[test]
fn v14_fdw_catalog_round_trip_and_validation() {
    let mut cache = DbCache::new();
    cache.coverage = fully_covering(None);
    cache.schemas.insert(
        "public".to_string(),
        crate::_internal::model::schema::SchemaState {
            name: "public".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    cache.capability_bits |= CAPABILITY_FDW;
    cache.foreign_data_wrappers = Some(std::collections::BTreeMap::from([(
        "postgres_fdw".to_string(),
        ForeignDataWrapperCache {
            name: "postgres_fdw".to_string(),
            owner: Some("postgres".to_string()),
            handler: Some(ObjectId::new("public", "postgres_fdw_handler")),
            validator: Some(ObjectId::new("public", "postgres_fdw_validator")),
            connection_handler: None,
        },
    )]));
    cache.foreign_servers = Some(std::collections::BTreeMap::from([(
        "warehouse".to_string(),
        ForeignServerCache {
            name: "warehouse".to_string(),
            fdw_name: "postgres_fdw".to_string(),
            server_type: Some("postgres".to_string()),
            server_version: Some("16".to_string()),
            owner: Some("postgres".to_string()),
        },
    )]));
    cache.user_mappings = Some(std::collections::BTreeSet::from([(
        "PUBLIC".to_string(),
        "warehouse".to_string(),
    )]));

    let ft_id = ObjectId::new("public", "remote_orders");
    let mut ft = RelationState::new(
        ft_id.clone(),
        ObjectId::new("", "postgres"),
        0,
        None,
        RelationKind::ForeignTable,
        crate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    ft.kind = RelationKind::ForeignTable;
    ft.foreign_server = Some("warehouse".to_string());
    cache.relations.insert(ft_id.clone(), ft);

    cache.validate_semantics().expect("valid FDW cache");
    let cfg = bincode::config::standard().with_variable_int_encoding();
    let encoded = bincode::serde::encode_to_vec(DbCacheVersioned::current(cache.clone()), cfg)
        .expect("encode V14 FDW cache");
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&encoded, cfg)
        .expect("decode V14 FDW cache")
        .0;
    let round_tripped = decoded
        .into_cache()
        .expect("validate round-tripped V14 FDW cache");
    assert_eq!(
        round_tripped.foreign_data_wrappers,
        cache.foreign_data_wrappers
    );
    assert_eq!(round_tripped.foreign_servers, cache.foreign_servers);
    assert_eq!(round_tripped.user_mappings, cache.user_mappings);
    assert_eq!(
        round_tripped
            .relations
            .get(&ft_id)
            .and_then(|r| r.foreign_server.as_deref()),
        Some("warehouse")
    );

    // 1. Missing CAPABILITY_FDW bit with populated FDW fields fails validation.
    let mut missing_cap = cache.clone();
    missing_cap.capability_bits &= !CAPABILITY_FDW;
    assert!(missing_cap.validate_semantics().is_err());

    // 2. Server referencing nonexistent FDW fails validation.
    let mut bad_srv = cache.clone();
    bad_srv.foreign_servers.as_mut().unwrap().insert(
        "orphan_srv".to_string(),
        ForeignServerCache {
            name: "orphan_srv".to_string(),
            fdw_name: "missing_fdw".to_string(),
            server_type: None,
            server_version: None,
            owner: None,
        },
    );
    assert!(bad_srv.validate_semantics().is_err());

    // 3. User mapping referencing nonexistent server fails validation.
    let mut bad_um = cache.clone();
    bad_um
        .user_mappings
        .as_mut()
        .unwrap()
        .insert(("PUBLIC".to_string(), "missing_srv".to_string()));
    assert!(bad_um.validate_semantics().is_err());

    // 4. Foreign table referencing nonexistent server fails validation.
    let mut bad_ft = cache.clone();
    bad_ft.relations.get_mut(&ft_id).unwrap().foreign_server = Some("missing_srv".to_string());
    assert!(bad_ft.validate_semantics().is_err());

    // 5. Regular table carrying foreign_server fails validation.
    let mut bad_rel = cache;
    let tbl_id = ObjectId::new("public", "regular_tbl");
    let mut tbl = RelationState::new(
        tbl_id.clone(),
        ObjectId::new("", "postgres"),
        0,
        None,
        RelationKind::Table,
        crate::_internal::model::relation::Persistence::Permanent,
        0,
    );
    tbl.kind = RelationKind::Table;
    tbl.foreign_server = Some("warehouse".to_string());
    bad_rel.relations.insert(tbl_id, tbl);
    assert!(bad_rel.validate_semantics().is_err());
}

#[test]
fn v14_extensibility_catalog_round_trip_and_validation() {
    use std::collections::BTreeMap;

    let mut cache = DbCache::new();
    cache.coverage = fully_covering(None);
    cache.schemas.insert(
        "public".to_string(),
        crate::_internal::model::schema::SchemaState {
            name: "public".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    cache.capability_bits |= CAPABILITY_EXTENSIBILITY;

    let mut languages = BTreeMap::new();
    languages.insert(
        "plpgsql".to_string(),
        LanguageCache {
            name: "plpgsql".to_string(),
            owner: Some("postgres".to_string()),
            trusted: true,
            handler: Some(ObjectId::new("pg_catalog", "plpgsql_call_handler()")),
            inline_handler: Some(ObjectId::new(
                "pg_catalog",
                "plpgsql_inline_handler(internal)",
            )),
            validator: Some(ObjectId::new("pg_catalog", "plpgsql_validator(oid)")),
        },
    );
    cache.languages = Some(languages);

    let mut transforms = BTreeMap::new();
    let ty_id = ObjectId::new("public", "hstore");
    transforms.insert(
        (ty_id.clone(), "plpgsql".to_string()),
        TransformCache {
            type_id: ty_id,
            language: "plpgsql".to_string(),
            from_sql: Some(ObjectId::new("public", "hstore_to_plpgsql(internal)")),
            to_sql: Some(ObjectId::new("public", "plpgsql_to_hstore(internal)")),
        },
    );
    cache.transforms = Some(transforms);

    let mut operators = BTreeMap::new();
    let op_key: OperatorKey = (
        "public".to_string(),
        "===".to_string(),
        Some("text".to_string()),
        Some("text".to_string()),
    );
    operators.insert(
        op_key.clone(),
        OperatorCache {
            schema: "public".to_string(),
            name: "===".to_string(),
            left_type: Some("text".to_string()),
            right_type: Some("text".to_string()),
            owner: Some("postgres".to_string()),
            procedure: Some(ObjectId::new("public", "eq_text(text, text)")),
        },
    );
    cache.operators = Some(operators);

    let mut opfamilies = BTreeMap::new();
    opfamilies.insert(
        (
            "public".to_string(),
            "my_ops".to_string(),
            "btree".to_string(),
        ),
        OpfamilyCache {
            schema: "public".to_string(),
            name: "my_ops".to_string(),
            method: "btree".to_string(),
            owner: Some("postgres".to_string()),
        },
    );
    cache.opfamilies = Some(opfamilies);

    let mut conversions = BTreeMap::new();
    let conv_id = ObjectId::new("public", "my_conv");
    conversions.insert(
        conv_id,
        ConversionCache {
            schema: "public".to_string(),
            name: "my_conv".to_string(),
            owner: Some("postgres".to_string()),
            source_encoding: "UTF8".to_string(),
            dest_encoding: "LATIN1".to_string(),
            function: Some(ObjectId::new("pg_catalog", "utf8_to_iso8859_1")),
            is_default: false,
        },
    );
    cache.conversions = Some(conversions);

    let mut ts_parsers = BTreeMap::new();
    let parser_id = ObjectId::new("pg_catalog", "default");
    ts_parsers.insert(
        parser_id.clone(),
        TsParserCache {
            schema: "pg_catalog".to_string(),
            name: "default".to_string(),
        },
    );
    cache.ts_parsers = Some(ts_parsers);

    let mut ts_templates = BTreeMap::new();
    let tmpl_id = ObjectId::new("pg_catalog", "simple");
    ts_templates.insert(
        tmpl_id.clone(),
        TsTemplateCache {
            schema: "pg_catalog".to_string(),
            name: "simple".to_string(),
        },
    );
    cache.ts_templates = Some(ts_templates);

    let mut ts_dicts = BTreeMap::new();
    let dict_id = ObjectId::new("public", "my_dict");
    ts_dicts.insert(
        dict_id.clone(),
        TsDictCache {
            schema: "public".to_string(),
            name: "my_dict".to_string(),
            owner: Some("postgres".to_string()),
            template: tmpl_id,
        },
    );
    cache.ts_dicts = Some(ts_dicts);

    let mut ts_configs = BTreeMap::new();
    let cfg_id = ObjectId::new("public", "my_cfg");
    ts_configs.insert(
        cfg_id,
        TsConfigCache {
            schema: "public".to_string(),
            name: "my_cfg".to_string(),
            owner: Some("postgres".to_string()),
            parser: parser_id,
            dictionaries: vec![dict_id],
        },
    );
    cache.ts_configs = Some(ts_configs);

    let mut view_op_deps = BTreeMap::new();
    view_op_deps.insert(ObjectId::new("public", "v_eq"), vec![op_key]);
    cache.view_operator_deps = Some(view_op_deps);

    cache
        .validate_semantics()
        .expect("valid extensibility cache");
    let cfg = bincode::config::standard().with_variable_int_encoding();
    let encoded = bincode::serde::encode_to_vec(DbCacheVersioned::current(cache.clone()), cfg)
        .expect("encode V14 extensibility cache");
    let decoded: DbCacheVersioned = bincode::serde::decode_from_slice(&encoded, cfg)
        .expect("decode V14 extensibility cache")
        .0;
    let loaded = decoded
        .into_cache()
        .expect("validate round-tripped V14 extensibility cache");
    assert_eq!(loaded.languages, cache.languages);
    assert_eq!(loaded.transforms, cache.transforms);
    assert_eq!(loaded.operators, cache.operators);
    assert_eq!(loaded.opfamilies, cache.opfamilies);
    assert_eq!(loaded.conversions, cache.conversions);
    assert_eq!(loaded.ts_parsers, cache.ts_parsers);
    assert_eq!(loaded.ts_templates, cache.ts_templates);
    assert_eq!(loaded.ts_dicts, cache.ts_dicts);
    assert_eq!(loaded.ts_configs, cache.ts_configs);
    assert_eq!(loaded.view_operator_deps, cache.view_operator_deps);

    // 1. Missing CAPABILITY_EXTENSIBILITY bit with populated extensibility fields fails validation.
    let mut missing_cap = cache.clone();
    missing_cap.capability_bits &= !CAPABILITY_EXTENSIBILITY;
    assert!(missing_cap.validate_semantics().is_err());

    // 2. Transform referencing nonexistent language fails validation.
    let mut bad_tr = cache.clone();
    bad_tr.transforms.as_mut().unwrap().insert(
        (ObjectId::new("public", "t"), "missing_lang".to_string()),
        TransformCache {
            type_id: ObjectId::new("public", "t"),
            language: "missing_lang".to_string(),
            from_sql: None,
            to_sql: None,
        },
    );
    assert!(bad_tr.validate_semantics().is_err());

    // 3. Dictionary referencing nonexistent template fails validation.
    let mut bad_dict = cache.clone();
    bad_dict.ts_dicts.as_mut().unwrap().insert(
        ObjectId::new("public", "orphan_dict"),
        TsDictCache {
            schema: "public".to_string(),
            name: "orphan_dict".to_string(),
            owner: None,
            template: ObjectId::new("public", "missing_tmpl"),
        },
    );
    assert!(bad_dict.validate_semantics().is_err());

    // 4. Configuration referencing nonexistent parser fails validation.
    let mut bad_cfg = cache.clone();
    bad_cfg.ts_configs.as_mut().unwrap().insert(
        ObjectId::new("public", "orphan_cfg"),
        TsConfigCache {
            schema: "public".to_string(),
            name: "orphan_cfg".to_string(),
            owner: None,
            parser: ObjectId::new("public", "missing_parser"),
            dictionaries: Vec::new(),
        },
    );
    assert!(bad_cfg.validate_semantics().is_err());

    // 5. Configuration referencing nonexistent dictionary fails validation.
    let mut bad_cfg_dict = cache.clone();
    bad_cfg_dict.ts_configs.as_mut().unwrap().insert(
        ObjectId::new("public", "bad_dict_cfg"),
        TsConfigCache {
            schema: "public".to_string(),
            name: "bad_dict_cfg".to_string(),
            owner: None,
            parser: ObjectId::new("pg_catalog", "default"),
            dictionaries: vec![ObjectId::new("public", "missing_dict")],
        },
    );
    assert!(bad_cfg_dict.validate_semantics().is_err());

    // 6. View operator dependency referencing nonexistent operator fails validation.
    let mut bad_vdep = cache.clone();
    bad_vdep.view_operator_deps.as_mut().unwrap().insert(
        ObjectId::new("public", "v_orphan"),
        vec![(
            "public".to_string(),
            "~~~".to_string(),
            Some("text".to_string()),
            Some("text".to_string()),
        )],
    );
    assert!(bad_vdep.validate_semantics().is_err());

    // 7. Mismatched ts_parsers / ts_templates key vs value fails validation.
    let mut bad_parser = cache.clone();
    bad_parser.ts_parsers.as_mut().unwrap().insert(
        ObjectId::new("public", "p1"),
        TsParserCache {
            schema: "public".to_string(),
            name: "p2".to_string(),
        },
    );
    assert!(bad_parser.validate_semantics().is_err());

    let mut bad_tmpl = cache;
    bad_tmpl.ts_templates.as_mut().unwrap().insert(
        ObjectId::new("public", "t1"),
        TsTemplateCache {
            schema: "public".to_string(),
            name: "t2".to_string(),
        },
    );
    assert!(bad_tmpl.validate_semantics().is_err());
}

#[test]
fn validate_semantics_rejects_inferred_schema_on_v14_entries_and_fdw_connection_handler() {
    use crate::_internal::db::cache::{
        CAPABILITY_EVENT_TRIGGERS, CAPABILITY_EXTENSIBILITY, CAPABILITY_FDW,
        CAPABILITY_NON_TABLE_PRIVILEGES, EventTriggerCache, ForeignDataWrapperCache, TsConfigCache,
    };

    let inferred = ObjectId {
        schema: "public".to_string(),
        name: "handler_fn".to_string(),
        inferred_schema: true,
    };

    // 1. PG 19 FDW connection_handler with inferred_schema must be rejected.
    let mut fdw_cache = DbCache::new();
    fdw_cache.coverage = fully_covering(None);
    fdw_cache.capability_bits |= CAPABILITY_FDW;
    fdw_cache.foreign_data_wrappers = Some(
        [(
            "postgres_fdw".to_string(),
            ForeignDataWrapperCache {
                name: "postgres_fdw".to_string(),
                owner: Some("postgres".to_string()),
                handler: None,
                validator: None,
                connection_handler: Some(inferred.clone()),
            },
        )]
        .into_iter()
        .collect(),
    );
    assert!(fdw_cache.validate_semantics().is_err());

    // 2. Event trigger handler with inferred_schema must be rejected.
    let mut et_cache = DbCache::new();
    et_cache.coverage = fully_covering(None);
    et_cache.capability_bits |= CAPABILITY_EVENT_TRIGGERS;
    et_cache.event_triggers = Some(
        [(
            "audit_ddl".to_string(),
            EventTriggerCache {
                name: "audit_ddl".to_string(),
                event: "ddl_command_end".to_string(),
                owner: Some("postgres".to_string()),
                function_id: inferred.clone(),
                enabled: 'O',
            },
        )]
        .into_iter()
        .collect(),
    );
    assert!(et_cache.validate_semantics().is_err());

    // 3. Function privilege key with inferred_schema must be rejected.
    let mut priv_cache = DbCache::new();
    priv_cache.coverage = fully_covering(None);
    priv_cache.capability_bits |= CAPABILITY_NON_TABLE_PRIVILEGES;
    priv_cache
        .function_privileges
        .insert(inferred.clone(), Default::default());
    assert!(priv_cache.validate_semantics().is_err());

    // 4. Text search configuration key with inferred_schema must be rejected.
    let mut ts_cache = DbCache::new();
    ts_cache.coverage = fully_covering(None);
    ts_cache.capability_bits |= CAPABILITY_EXTENSIBILITY;
    ts_cache.ts_configs = Some(
        [(
            inferred.clone(),
            TsConfigCache {
                schema: "public".to_string(),
                name: "handler_fn".to_string(),
                owner: Some("postgres".to_string()),
                parser: ObjectId::new("pg_catalog", "default"),
                dictionaries: vec![],
            },
        )]
        .into_iter()
        .collect(),
    );
    assert!(ts_cache.validate_semantics().is_err());
}

#[test]
fn validate_semantics_validates_large_constraint_and_index_catalogs() {
    use crate::_internal::model::constraint::{ConstraintKind, ConstraintState};
    use crate::_internal::model::index::{IndexDefinition, IndexKey};

    let mut cache = DbCache::new();
    cache.coverage = fully_covering(None);
    cache.schemas.insert(
        "public".to_string(),
        crate::_internal::model::schema::SchemaState {
            name: "public".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );

    for i in 0..300 {
        let table_id = ObjectId::new("public", format!("tbl_{i}"));
        let index_id = ObjectId::new("public", format!("tbl_{i}_pkey"));
        cache
            .relations
            .insert(table_id.clone(), table(table_id.clone(), &["id"]));
        let mut def = IndexDefinition::new(vec![IndexKey::column("id")]);
        def.method = Some("btree".to_string());
        def.unique = true;
        cache.indexes.push(IndexCache {
            index_id: index_id.clone(),
            table_id: table_id.clone(),
            definition: def,
            dependency_columns: vec!["id".to_string()],
            dependency_columns_known: true,
            is_immediate: true,
        });
        cache.constraints.push(ConstraintState {
            table_id: table_id.clone(),
            name: format!("tbl_{i}_pkey"),
            kind: ConstraintKind::PrimaryKey,
            validated: true,
            enforced: true,
            definition: None,
            backing_index: Some(index_id),
        });
        cache.constraint_keys.push(ConstraintKeyCache {
            table_id,
            constraint_name: format!("tbl_{i}_pkey"),
            columns: vec!["id".to_string()],
            is_primary: true,
        });
    }

    assert!(
        cache.validate_semantics().is_ok(),
        "large catalog should validate cleanly: {:?}",
        cache.validate_semantics()
    );
}

#[test]
fn validated_db_cache_rejects_invalid_and_preserves_valid() {
    let valid = synced_cache();
    let wrapped = DbCacheVersioned::current(valid)
        .into_validated_cache()
        .expect("valid cache must decode into ValidatedDbCache");
    assert_eq!(wrapped.as_cache().search_path, vec!["public".to_string()]);

    let mut invalid = DbCache::new();
    invalid.pg_version_num = Some(90_000);
    assert!(
        ValidatedDbCache::try_new(invalid).is_err(),
        "unsupported pg_version_num must be rejected by ValidatedDbCache::try_new"
    );
}
