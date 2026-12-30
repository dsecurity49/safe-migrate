use safe_migrate::api;
use std::error::Error as _;

#[test]
fn public_api_analyzes_a_typed_migration_chain_with_an_opaque_baseline() {
    let config = api::Config::default()
        .with_cache_encryption(false)
        .with_tier_thresholds(100_000, 10_000);
    let outcome = api::analyze_chain(
        &config,
        [api::Migration::new("migration.sql", "")],
        &api::Baseline::unavailable(),
    )
    .expect("the supported API should accept a valid empty migration");

    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.confidence(), api::Confidence::Tainted);
    assert_eq!(outcome.evidence().len(), 1);
    assert_eq!(
        outcome.evidence()[0].code,
        api::EvidenceCode::BaselineUnavailable
    );
    assert!(api::rule(&api::Config::default(), "missing-idempotency").is_ok());
}

#[test]
fn public_config_builders_cover_every_runtime_setting() {
    let rule = api::RuleConfig::new()
        .disabled(true)
        .tier_thresholds(Some(25), Some(10));
    let config = api::Config::default()
        .with_cache_encryption(true)
        .with_auto_sync(true)
        .with_stale_stats_days(3)
        .with_tier_thresholds(500, 50)
        .with_default_rows(250)
        .with_toast_width_threshold_bytes(1024)
        .with_assumed_postgres_version(170000)
        .with_schema_scope(["public"])
        .with_rule("missing-idempotency", rule.clone())
        .enable_rule("missing-idempotency")
        .disable_rule("require-lock-timeout");

    assert!(config.cache_encryption());
    assert!(config.auto_sync());
    assert_eq!(config.stale_stats_days(), 3);
    assert_eq!(config.tier1_threshold_rows(), 500);
    assert_eq!(config.tier2_threshold_rows(), 50);
    assert_eq!(config.default_rows(), 250);
    assert_eq!(config.toast_width_threshold_bytes(), 1024);
    assert_eq!(config.assumed_postgres_version(), Some(170000));
    assert_eq!(
        config.schema_scope(),
        Some([String::from("public")].as_slice())
    );
    assert!(!config.is_rule_disabled("missing-idempotency"));
    assert!(config.is_rule_disabled("require-lock-timeout"));
    assert_eq!(
        config
            .rule_config("missing-idempotency")
            .unwrap()
            .disabled_override(),
        Some(false)
    );
    assert_eq!(rule.disabled_override(), Some(true));
    assert_eq!(rule.tier1_threshold_rows(), Some(25));
    assert_eq!(rule.tier2_threshold_rows(), Some(10));
}

#[test]
fn unavailable_baseline_is_honest_in_every_report_surface() {
    let config = api::Config::default();
    let baseline = api::Baseline::unavailable();
    let inspection = baseline.inspect();
    assert!(!inspection.available);
    assert_eq!(inspection.format_version, None);
    assert_eq!(inspection.observed_settings.lock_timeout_ms, None);

    let outcome = api::analyze(
        &config,
        "001_create_users.sql",
        "CREATE TABLE users (id bigint);",
        &baseline,
    )
    .expect("analyze with conservative defaults");
    assert_eq!(outcome.baseline().status, api::BaselineStatus::Unavailable);
    assert_eq!(outcome.confidence(), api::Confidence::Tainted);
    assert_eq!(
        serde_json::to_value(outcome.confidence()).unwrap(),
        "Tainted"
    );

    let json = outcome.json();
    assert_eq!(json["baseline"]["status"], "unavailable");
    assert_eq!(json["baseline"]["auto_sync"], "not_requested");
    assert_eq!(
        json["baseline"],
        serde_json::to_value(outcome.baseline()).unwrap()
    );
    assert_eq!(
        json["evidence"],
        serde_json::to_value(outcome.evidence()).unwrap()
    );
    assert!(outcome.markdown().contains("## Baseline"));
}

#[test]
fn public_finding_serialization_matches_the_report_contract() {
    let config = api::Config::default();
    let baseline = api::Baseline::unavailable();
    let outcome = api::analyze(
        &config,
        "001_create_users.sql",
        "CREATE TABLE users (id bigint);",
        &baseline,
    )
    .unwrap();
    let finding = outcome
        .findings()
        .iter()
        .find(|finding| finding.rule_id == "missing-idempotency")
        .expect("CREATE TABLE without a guard should be reported");
    assert_eq!(finding.object_kind, api::ObjectKind::Table);
    let value = serde_json::to_value(finding).unwrap();

    assert!(value.get("fk_dependency_related").is_none());
    assert!(value.get("rule_title").is_none());
    assert!(value.get("rule_summary").is_none());
    assert!(value.get("impact").is_none());
    assert!(value.get("dedup_key").is_none());
    assert!(value.get("operation_kind").is_none());
    // Certainty is reported only when it is not the exact default.
    assert!(!finding.certainty.is_exact());
    assert!(value.get("certainty").is_some());
    let report_finding = outcome.json()["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["rule_id"] == finding.rule_id)
        .unwrap()
        .clone();
    assert_eq!(value, report_finding);
    assert_eq!(
        outcome.json()["rules"]["missing-idempotency"],
        "Missing idempotency"
    );
}

#[test]
fn outcome_exposes_the_same_verdict_and_summary_as_its_reports() {
    let outcome = api::analyze(
        &api::Config::default(),
        "001_create_users.sql",
        "CREATE TABLE users (id bigint);",
        &api::Baseline::unavailable(),
    )
    .unwrap();

    assert_eq!(outcome.verdict(), api::Verdict::Safe);
    assert_eq!(outcome.verdict().as_str(), "SAFE");
    assert_eq!(
        outcome.recommendation(),
        "no blocking finding, but baseline evidence is uncertain — review before deploying"
    );
    let summary = outcome.summary();
    assert_eq!(summary.total, outcome.findings().len());
    assert_eq!(summary.total, summary.tier1 + summary.tier2 + summary.tier3);
    assert_eq!(outcome.json()["verdict"], "SAFE");
    assert_eq!(outcome.json()["schema_version"], api::REPORT_SCHEMA_VERSION);
    assert_eq!(
        outcome.json()["summary"],
        serde_json::to_value(summary).unwrap()
    );
}

#[cfg(feature = "cache-io")]
#[test]
fn optional_baseline_only_downgrades_a_missing_file() {
    let directory = tempfile::tempdir().unwrap();
    let config = api::Config::default();
    let missing = directory.path().join("missing.cache");
    let baseline = api::Baseline::load_optional(&missing, &config).unwrap();

    assert!(!baseline.is_available());
}

#[test]
fn configuration_errors_have_a_stable_kind_and_source() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("invalid.toml");
    std::fs::write(&path, "auto_syn = true").unwrap();
    let error = api::Config::load_required_from_file(&path).unwrap_err();

    assert_eq!(error.kind(), api::ErrorKind::Configuration);
    assert!(error.source().is_some());

    let unknown = api::rule(&api::Config::default(), "not-a-rule").unwrap_err();
    assert_eq!(unknown.kind(), api::ErrorKind::UnknownRule);
}

#[cfg(all(feature = "sync", feature = "cache-io"))]
#[test]
fn public_io_and_validation_errors_retain_their_source_chain() {
    let remote = api::DatabaseUrl::new("postgres://db.example.com/app").unwrap_err();
    assert_eq!(remote.kind(), api::ErrorKind::Configuration);
    assert!(remote.source().is_some());

    let directory = tempfile::tempdir().unwrap();
    let cache = directory.path().join("truncated.cache");
    std::fs::write(&cache, b"not-zstd").unwrap();
    let error = api::Baseline::load(&cache, &api::Config::default().with_cache_encryption(false))
        .unwrap_err();
    assert_eq!(error.kind(), api::ErrorKind::Cache);
    assert!(error.source().is_some());
}

#[test]
fn config_and_baseline_can_be_reused_across_analyses() {
    let config = api::Config::default();
    let baseline = api::Baseline::unavailable();

    for filename in ["001.sql", "002.sql"] {
        api::analyze(&config, filename, "", &baseline).unwrap();
    }
}

#[test]
fn public_api_values_remain_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<api::Config>();
    assert_send_sync::<api::Baseline>();
    assert_send_sync::<api::AnalysisOutcome>();
    assert_send_sync::<api::Error>();
    #[cfg(feature = "sync")]
    assert_send_sync::<api::DatabaseUrl>();
    #[cfg(feature = "cache-io")]
    assert_send_sync::<api::CacheKey>();
    assert_send_sync::<api::FrameworkPreset>();
}

#[cfg(all(feature = "sync", feature = "cache-io"))]
#[test]
fn public_secret_inputs_are_validated_and_redacted() {
    let secret_url = "postgres://private-user:private-password@localhost/app";
    let database_url = api::DatabaseUrl::new(secret_url).unwrap();
    let database_debug = format!("{database_url:?}");
    assert!(!database_debug.contains("private-user"));
    assert!(!database_debug.contains("private-password"));

    let secret_key = "42".repeat(32);
    let cache_key = api::CacheKey::from_hex(&secret_key).unwrap();
    assert!(!format!("{cache_key:?}").contains(&secret_key));
    assert_eq!(
        format!("{:?}", api::CacheKey::from_bytes([7; 32])),
        "CacheKey([REDACTED])"
    );

    let remote = api::DatabaseUrl::new("postgres://db.example.com/app").unwrap_err();
    assert_eq!(remote.kind(), api::ErrorKind::Configuration);
    assert!(api::CacheKey::from_hex("not-a-key").is_err());
}

#[cfg(all(feature = "sync", feature = "cache-io"))]
#[test]
fn explicit_sync_secrets_must_match_encryption_configuration() {
    let database_url = api::DatabaseUrl::new("postgres://localhost/app").unwrap();
    let cache_key = api::CacheKey::from_hex(&"42".repeat(32)).unwrap();
    let output = tempfile::tempdir().unwrap().path().join("baseline.cache");

    let missing_key = api::sync_with_secrets(
        &output,
        &api::Config::default().with_cache_encryption(true),
        None,
        &database_url,
        None,
    )
    .unwrap_err();
    assert_eq!(missing_key.kind(), api::ErrorKind::Configuration);

    let unexpected_key = api::sync_with_secrets(
        &output,
        &api::Config::default().with_cache_encryption(false),
        None,
        &database_url,
        Some(&cache_key),
    )
    .unwrap_err();
    assert_eq!(unexpected_key.kind(), api::ErrorKind::Configuration);

    let missing_cache = tempfile::tempdir().unwrap().path().join("missing.cache");
    let invalid_optional_load = api::Baseline::load_optional_with_key(
        &missing_cache,
        &api::Config::default().with_cache_encryption(false),
        &cache_key,
    )
    .unwrap_err();
    assert_eq!(invalid_optional_load.kind(), api::ErrorKind::Configuration);

    let optional = api::Baseline::load_optional_with_key(
        &missing_cache,
        &api::Config::default().with_cache_encryption(true),
        &cache_key,
    )
    .unwrap();
    assert!(!optional.is_available());
}

#[test]
fn unsafe_conservative_defaults_are_rejected_at_the_api_boundary() {
    let zero_rows = api::Config::default().with_default_rows(0);
    assert_eq!(
        zero_rows.validate().unwrap_err().kind(),
        api::ErrorKind::Configuration
    );

    let invalid_width = api::Config::default().with_toast_width_threshold_bytes(0);
    assert_eq!(
        invalid_width.validate().unwrap_err().kind(),
        api::ErrorKind::Configuration
    );

    assert!(
        api::Config::default()
            .with_assumed_postgres_version(140_000)
            .validate()
            .is_ok()
    );
    assert!(
        api::Config::default()
            .with_assumed_postgres_version(199_999)
            .validate()
            .is_ok()
    );
    for unsupported in [0, 130_999, 200_000, u32::MAX] {
        assert_eq!(
            api::Config::default()
                .with_assumed_postgres_version(unsupported)
                .validate()
                .unwrap_err()
                .kind(),
            api::ErrorKind::Configuration,
            "unsupported assumed PostgreSQL version {unsupported} was accepted"
        );
    }
}

#[test]
fn public_api_framework_preset_and_strict_lock_timeout_control_verdicts() {
    let prisma = api::Config::default().with_framework(api::FrameworkPreset::Prisma);
    assert_eq!(prisma.framework(), Some(api::FrameworkPreset::Prisma));
    assert!(prisma.assume_in_transaction());

    // Single-statement Prisma script does NOT open an implicit transaction block.
    let single_prisma_outcome = api::analyze(
        &prisma,
        "20260101_add_idx.sql",
        "CREATE INDEX CONCURRENTLY idx_users_email ON users (email);",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert!(
        !single_prisma_outcome
            .findings()
            .iter()
            .any(|f| f.rule_id == "concurrent-in-transaction")
    );

    // Multi-statement Prisma script DOES run inside an implicit transaction block.
    let multi_prisma_outcome = api::analyze(
        &prisma,
        "20260101_add_idx_multi.sql",
        "SET lock_timeout = '2s'; CREATE INDEX CONCURRENTLY idx_users_email ON users (email);",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert_eq!(multi_prisma_outcome.verdict(), api::Verdict::Halt);
    assert!(
        multi_prisma_outcome
            .findings()
            .iter()
            .any(|f| f.rule_id == "concurrent-in-transaction" && f.tier == api::Tier::Tier1)
    );

    // Flyway runs pure non-transactional scripts outside an implicit transaction,
    // while mixed transactional + non-transactional scripts stay transactional under mixed=false.
    let flyway = api::Config::default().with_framework(api::FrameworkPreset::Flyway);
    let flyway_pure_concurrent = api::analyze(
        &flyway,
        "V1__add_idx.sql",
        "CREATE INDEX CONCURRENTLY idx_users_email ON users (email);",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert!(
        !flyway_pure_concurrent
            .findings()
            .iter()
            .any(|f| f.rule_id == "concurrent-in-transaction")
    );
    let flyway_mixed = api::analyze(
        &flyway,
        "V1b__mixed_idx.sql",
        "SET lock_timeout = '2s'; CREATE INDEX CONCURRENTLY idx_users_email ON users (email);",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert!(
        flyway_mixed
            .findings()
            .iter()
            .any(|f| f.rule_id == "concurrent-in-transaction" && f.tier == api::Tier::Tier1)
    );
    // Explicit override still forces an implicit transaction even under Flyway.
    let flyway_forced = flyway.with_assume_in_transaction(true);
    let flyway_forced_outcome = api::analyze(
        &flyway_forced,
        "V2__add_idx.sql",
        "CREATE INDEX CONCURRENTLY idx_users_email ON users (email);",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert!(
        flyway_forced_outcome
            .findings()
            .iter()
            .any(|f| f.rule_id == "concurrent-in-transaction" && f.tier == api::Tier::Tier1)
    );

    let strict = api::Config::default().with_strict_lock_timeout(true);
    assert!(strict.strict_lock_timeout());
    let alter_outcome = api::analyze(
        &strict,
        "20260102_alter_users.sql",
        "ALTER TABLE users ADD COLUMN nickname text;",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert_eq!(alter_outcome.verdict(), api::Verdict::Halt);
    assert!(
        alter_outcome
            .findings()
            .iter()
            .any(|f| f.rule_id == "require-lock-timeout" && f.tier == api::Tier::Tier1)
    );

    let create_table_outcome = api::analyze(
        &strict,
        "20260103_create_events.sql",
        "CREATE TABLE IF NOT EXISTS events (id bigint);",
        &api::Baseline::unavailable(),
    )
    .unwrap();
    assert_eq!(create_table_outcome.verdict(), api::Verdict::Safe);
    assert!(
        !create_table_outcome
            .findings()
            .iter()
            .any(|f| f.rule_id == "require-lock-timeout" && f.tier == api::Tier::Tier1)
    );
}

#[test]
fn flyway_non_transactional_scripts_include_reindex_schema_and_targetless_cluster() {
    let flyway = api::Config::default().with_framework(api::FrameworkPreset::Flyway);
    for (filename, sql) in [
        ("V1__reindex_schema.sql", "REINDEX SCHEMA public;"),
        ("V2__cluster_all.sql", "CLUSTER;"),
    ] {
        let outcome = api::analyze(&flyway, filename, sql, &api::Baseline::unavailable()).unwrap();
        assert!(
            !outcome.findings().iter().any(|f| {
                f.rule_id == "concurrent-in-transaction" || f.rule_id == "chain-conflict"
            }),
            "{filename} should run non-transactionally under Flyway: {:?}",
            outcome.findings()
        );
    }

    // Contrast: under a transactional framework preset, targetless CLUSTER conflicts.
    let diesel = api::Config::default().with_framework(api::FrameworkPreset::Diesel);
    let tx_cluster =
        api::analyze(&diesel, "up.sql", "CLUSTER;", &api::Baseline::unavailable()).unwrap();
    assert!(
        tx_cluster.findings().iter().any(|f| {
            f.rule_id == "chain-conflict"
                && f.reason.contains("cannot run inside a transaction block")
        }),
        "targetless CLUSTER should conflict inside a transactional framework: {:?}",
        tx_cluster.findings()
    );
}

#[test]
fn in_memory_baseline_rejects_malformed_bytes_without_native_io() {
    let err = api::Baseline::from_uncompressed_bytes(b"not-a-cache").unwrap_err();
    assert_eq!(err.kind(), api::ErrorKind::Cache);

    let err = api::Baseline::unavailable()
        .to_uncompressed_bytes()
        .unwrap_err();
    assert_eq!(err.kind(), api::ErrorKind::Cache);
}

#[cfg(feature = "cache-io")]
#[test]
fn demo_baseline_round_trips_through_uncompressed_bytes_with_identical_analysis() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let demo_dir = manifest_dir.join("examples").join("demo");
    let config = api::Config::load_required_from_file(&demo_dir.join("safe-migrate.toml"))
        .expect("demo safe-migrate.toml should load");
    let disk_baseline = api::Baseline::load(&demo_dir.join(".safe-migrate.cache"), &config)
        .expect("demo .safe-migrate.cache should load");

    let uncompressed = disk_baseline
        .to_uncompressed_bytes()
        .expect("demo baseline should serialize to uncompressed bytes");
    let memory_baseline = api::Baseline::from_uncompressed_bytes(&uncompressed)
        .expect("uncompressed demo baseline should decode in memory");

    assert!(memory_baseline.is_available());
    assert_eq!(
        memory_baseline.inspect().contents,
        disk_baseline.inspect().contents
    );

    for filename in [
        "001_safe_migration.sql",
        "002_blocking_index.sql",
        "003_dangerous_rewrite.sql",
    ] {
        let sql = std::fs::read_to_string(demo_dir.join(filename))
            .expect("demo migration SQL should be readable");
        let disk_outcome = api::analyze(&config, filename, &sql, &disk_baseline)
            .expect("disk baseline analysis should succeed");
        let mem_outcome = api::analyze(&config, filename, &sql, &memory_baseline)
            .expect("in-memory baseline analysis should succeed");

        assert_eq!(mem_outcome.verdict(), disk_outcome.verdict(), "{filename}");
        assert_eq!(
            mem_outcome.findings().len(),
            disk_outcome.findings().len(),
            "{filename}"
        );
        let disk_rules: Vec<&str> = disk_outcome
            .findings()
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        let mem_rules: Vec<&str> = mem_outcome
            .findings()
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(mem_rules, disk_rules, "{filename}");
    }
}

#[test]
fn rule_catalog_exposes_default_enabled_and_migration_strips_utf8_bom() {
    let config = api::Config::default();
    let opt_in = api::rule(&config, "require-primary-key").expect("opt-in rule exists");
    assert!(!opt_in.default_enabled);
    assert!(!opt_in.enabled);

    let default_on = api::rule(&config, "blocking-constraint").expect("default rule exists");
    assert!(default_on.default_enabled);
    assert!(default_on.enabled);

    let enabled_config = config.with_rule(
        "require-primary-key",
        api::RuleConfig::new().disabled(false),
    );
    let opt_in_enabled = api::rule(&enabled_config, "require-primary-key").expect("rule exists");
    assert!(!opt_in_enabled.default_enabled);
    assert!(opt_in_enabled.enabled);

    let bom_sql = "\u{feff}CREATE TABLE bom_users (id BIGINT PRIMARY KEY);";
    let outcome = api::analyze(
        &api::Config::default(),
        "001_bom.sql",
        bom_sql,
        &api::Baseline::unavailable(),
    )
    .expect("UTF-8 BOM migration should parse cleanly");
    assert_eq!(outcome.verdict(), api::Verdict::Safe);
}
