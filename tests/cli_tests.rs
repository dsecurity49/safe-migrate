use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use safe_migrate::_internal::ast::identifiers::ObjectId;
use safe_migrate::_internal::db::cache::{
    CACHE_MAGIC, CatalogCoverage, CatalogFamily, DbCacheVersioned, SchemaCoverage,
};
use safe_migrate::_internal::model::relation::{Persistence, RelationKind, RelationState};
use safe_migrate::_internal::model::schema::SchemaState;

fn parse_json_stdout(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("stdout must contain exactly one JSON document")
}

fn write_fresh_cache(path: &std::path::Path) {
    write_cache_with_timestamp(
        path,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
}

fn write_cache_file(path: &std::path::Path, cache: safe_migrate::_internal::db::cache::DbCache) {
    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    let config = bincode::config::standard().with_variable_int_encoding();
    encoder.write_all(CACHE_MAGIC).unwrap();
    bincode::serde::encode_into_std_write(DbCacheVersioned::current(cache), &mut encoder, config)
        .unwrap();
    encoder.finish().unwrap();
    fs::write(path, compressed).unwrap();
}

fn write_cache_with_timestamp(path: &std::path::Path, created_at_unix_secs: u64) {
    let mut cache = crate::common::synced_cache();
    cache.metadata.created_at_unix_secs = Some(created_at_unix_secs);
    let relation_id = ObjectId::new("public", "test_table");
    cache.insert_baseline(
        relation_id.clone(),
        RelationState::new(
            relation_id,
            ObjectId::new("", "postgres"),
            0,
            Some(0),
            RelationKind::Table,
            Persistence::Permanent,
            0,
        ),
    );
    write_cache_file(path, cache);
}

/// A cache synced for one schema only, so rules about public objects must
/// decline with a remedy instead of guessing from an absent baseline.
fn write_scoped_cache(path: &std::path::Path) {
    let schemas = vec!["app".to_string()];
    let mut cache = crate::common::synced_cache();
    cache.metadata.created_at_unix_secs = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    cache.metadata.schemas = Some(schemas.clone());
    cache.coverage = CatalogCoverage::for_families(
        SchemaCoverage::from_sync_scope(Some(&schemas)),
        CatalogFamily::ALL,
    );
    write_cache_file(path, cache);
}

#[test]
fn test_cli_help() {
    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("--help");
    let output = cmd.output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("Check PostgreSQL migrations against a synchronized database baseline")
    );
    assert!(!stdout.contains("prevent blocking locks"));
    assert!(stdout.contains("Sync PostgreSQL schema metadata and statistics into a local cache"));
    assert!(!stdout.contains("Sync database table statistics"));
    assert!(stdout.contains("init"));
}

#[test]
fn init_cache_key_generates_expected_secret_format() {
    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd.args(["init", "cache-key"]).output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let key = String::from_utf8(output.stdout).unwrap();
    let key = key.trim_end();
    assert_eq!(key.len(), 64);
    assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[cfg(unix)]
#[test]
fn init_cache_key_sends_secret_to_github_cli_over_stdin() {
    use std::os::unix::fs::PermissionsExt;

    let test_dir = tempfile::tempdir().unwrap();
    let fake_gh = test_dir.path().join("gh");
    let captured = test_dir.path().join("captured-secret");
    fs::write(
        &fake_gh,
        "#!/bin/sh\nset -eu\ntest \"$#\" -eq 3\ntest \"$1:$2:$3\" = secret:set:SAFE_MIGRATE_CACHE_KEY\ncat > \"$CAPTURED_SECRET\"\n",
    )
    .unwrap();
    let mut permissions = fs::metadata(&fake_gh).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&fake_gh, permissions).unwrap();
    let existing_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.args(["init", "cache-key", "--set-github-secret"])
        .env("CAPTURED_SECRET", &captured)
        .env(
            "PATH",
            format!("{}:{existing_path}", test_dir.path().display()),
        )
        .assert()
        .success();

    let key = fs::read_to_string(captured).unwrap();
    assert_eq!(key.len(), 64);
    assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[test]
fn init_github_actions_creates_separate_analysis_and_baseline_workflows() {
    let project = tempfile::tempdir().unwrap();
    fs::create_dir(project.path().join("migrations")).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.current_dir(project.path())
        .args([
            "init",
            "github-actions",
            "--path",
            "migrations",
            "--branch",
            "main",
        ])
        .assert()
        .success();

    let analysis =
        fs::read_to_string(project.path().join(".github/workflows/safe-migrate.yml")).unwrap();
    let baseline = fs::read_to_string(
        project
            .path()
            .join(".github/workflows/safe-migrate-baseline.yml"),
    )
    .unwrap();
    assert!(analysis.contains("\n  pull_request:\n    branches: ['main']"));
    assert!(analysis.contains("\n  merge_group:"));
    assert!(analysis.contains("\n  lint:\n    runs-on: ubuntu-latest"));
    assert!(analysis.contains("\n    timeout-minutes: 15"));
    assert!(analysis.contains("\n          path: 'migrations'"));
    assert!(analysis.contains("SAFE_MIGRATE_CACHE_KEY"));
    assert!(!analysis.contains("DATABASE_URL"));
    assert!(!analysis.contains("sync: 'true'"));

    assert!(baseline.contains("\n  workflow_dispatch:"));
    assert!(baseline.contains("\n  schedule:\n    - cron: '23 3 * * 1,4'"));
    assert!(baseline.contains("\npermissions: {}"));
    assert!(baseline.contains("\n      name: safe-migrate-baseline"));
    assert!(baseline.contains("\n      deployment: false"));
    assert!(baseline.contains("\n    timeout-minutes: 15"));
    assert!(baseline.contains("DATABASE_URL: ${{ secrets.SAFE_MIGRATE_DATABASE_URL }}"));
    assert!(baseline.contains("\n          sync: 'true'"));
    assert!(!baseline.contains("actions/checkout"));
    assert!(!baseline.contains("\n          path:"));

    let mut overwrite = crate::common::safe_migrate_command();
    let assertion = overwrite
        .current_dir(project.path())
        .args([
            "init",
            "github-actions",
            "--path",
            "migrations",
            "--branch",
            "main",
        ])
        .assert()
        .failure();
    assert!(
        String::from_utf8_lossy(&assertion.get_output().stderr)
            .contains("use --force to replace both workflows")
    );
}

#[test]
fn init_github_actions_supports_a_custom_default_branch_and_output_directory() {
    let project = tempfile::tempdir().unwrap();
    fs::create_dir(project.path().join("db [migrations]")).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.current_dir(project.path())
        .args([
            "init",
            "github-actions",
            "--path",
            "db [migrations]",
            "--branch",
            "trunk",
            "--output-dir",
            "ci",
        ])
        .assert()
        .success();

    let analysis = fs::read_to_string(project.path().join("ci/safe-migrate.yml")).unwrap();
    let baseline = fs::read_to_string(project.path().join("ci/safe-migrate-baseline.yml")).unwrap();
    assert!(analysis.contains("\n    branches: ['trunk']"));
    assert!(analysis.contains("\n          path: 'db [migrations]'"));
    assert!(baseline.contains("\n    if: github.ref == 'refs/heads/trunk'"));
}

#[test]
fn init_github_actions_does_not_read_secrets_from_noninteractive_input() {
    let project = tempfile::tempdir().unwrap();
    fs::create_dir(project.path().join("migrations")).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assertion = cmd
        .current_dir(project.path())
        .args([
            "init",
            "github-actions",
            "--path",
            "migrations",
            "--branch",
            "main",
            "--configure-secrets",
        ])
        .assert()
        .failure();
    assert!(
        String::from_utf8_lossy(&assertion.get_output().stderr)
            .contains("requires an interactive terminal")
    );
    assert!(
        !project
            .path()
            .join(".github/workflows/safe-migrate.yml")
            .exists()
    );
    assert!(
        !project
            .path()
            .join(".github/workflows/safe-migrate-baseline.yml")
            .exists()
    );
}

#[test]
fn init_github_actions_requires_a_detectable_default_branch() {
    let project = tempfile::tempdir().unwrap();
    fs::create_dir(project.path().join("migrations")).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assertion = cmd
        .current_dir(project.path())
        .args(["init", "github-actions", "--path", "migrations"])
        .assert()
        .failure();
    assert!(
        String::from_utf8_lossy(&assertion.get_output().stderr)
            .contains("Could not detect the default branch")
    );
    assert!(
        !project
            .path()
            .join(".github/workflows/safe-migrate.yml")
            .exists()
    );
}

#[test]
fn rules_command_lists_registry_descriptors_in_json() {
    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd.arg("rules").arg("--json").output().unwrap();
    assert!(output.status.success());
    let report = parse_json_stdout(&output);
    // The catalogue is versioned independently of the lint report, and its
    // version 3 is what tells consumers `remediation` became `recipe`.
    assert_eq!(report["schema_version"], 3);
    let rules = report["rules"].as_array().expect("rules array");
    assert_eq!(rules.len(), 81);
    assert_eq!(rules[0]["id"], "irreversible-migration");
    assert_eq!(rules[0]["title"], "Irreversible migration");
    assert!(rules[0].get("recipe").is_some());
    assert!(rules[0].get("remediation").is_none());
    assert!(
        rules[0]["supported_configuration_fields"]
            .as_array()
            .expect("configuration fields")
            .iter()
            .any(|field| field == "disabled")
    );
    assert_eq!(rules[0]["effective"]["enabled"], true);
    for rule_id in ["require-lock-timeout", "require-statement-timeout"] {
        let rule = rules
            .iter()
            .find(|rule| rule["id"] == rule_id)
            .expect("timeout rule descriptor");
        assert_eq!(rule["default_tier"], "Tier2");
        assert_eq!(
            rule["supported_configuration_fields"],
            serde_json::json!(["disabled"])
        );
        assert_eq!(rule["effective"], serde_json::json!({ "enabled": true }));
    }
}

#[test]
fn rules_command_separates_human_descriptors() {
    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd.arg("rules").arg("--no-color").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(stdout.starts_with("Irreversible migration (irreversible-migration)\n"));
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.len() >= 40 && line.bytes().all(|byte| byte == b'-'))
            .count(),
        80
    );
}

#[test]
fn rules_command_filters_one_rule_and_rejects_unknown_ids() {
    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd
        .arg("rules")
        .arg("--rule")
        .arg("require-concurrent-index")
        .arg("--json")
        .output()
        .unwrap();
    assert!(output.status.success());
    let report = parse_json_stdout(&output);
    assert_eq!(report["rules"].as_array().unwrap().len(), 1);
    assert_eq!(report["rules"][0]["id"], "require-concurrent-index");

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        config,
        "[rules.require-concurrent-index]\ndisabled = true\ntier1_threshold_rows = 123\ntier2_threshold_rows = 45"
    )
    .unwrap();
    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd
        .arg("rules")
        .arg("--rule")
        .arg("require-concurrent-index")
        .arg("--json")
        .arg("--config")
        .arg(config.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let configured = parse_json_stdout(&output);
    assert_eq!(configured["rules"][0]["effective"]["enabled"], false);
    assert_eq!(
        configured["rules"][0]["effective"]["tier1_threshold_rows"],
        123
    );
    assert_eq!(
        configured["rules"][0]["effective"]["tier2_threshold_rows"],
        45
    );

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("rules")
        .arg("--rule")
        .arg("unknown-rule")
        .assert()
        .code(1);
    assert!(
        String::from_utf8_lossy(&assert.get_output().stderr)
            .contains("Unknown primary rule ID 'unknown-rule'")
    );
}

#[test]
fn test_cli_rejects_unknown_configured_rule_id() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "SELECT 1;").unwrap();
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "[rules.concurent-index]\ndisabled = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--config")
        .arg(config_file.path())
        .arg("--no-cache")
        .assert()
        .code(1);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("Unknown primary rule ID(s): concurent-index"));
    assert!(stderr.contains("require-concurrent-index"));
}

#[test]
fn test_cli_rejects_thresholds_unsupported_by_a_rule() {
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        config_file,
        "[rules.require-lock-timeout]\ntier1_threshold_rows = 1"
    )
    .unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("rules")
        .arg("--json")
        .arg("--config")
        .arg(config_file.path())
        .assert()
        .code(1);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("Rule 'require-lock-timeout' does not support 'tier1_threshold_rows'"));
}

#[test]
fn test_cli_rejects_unknown_configuration_setting() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "SELECT 1;").unwrap();
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_syn = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--config")
        .arg(config_file.path())
        .arg("--no-cache")
        .assert()
        .code(1);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("unknown field `auto_syn`"));
    assert!(stderr.contains("auto_sync"));
}

#[test]
fn test_cli_lint_nonexistent_file() {
    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("lint").arg("--file").arg("nonexistent_file.sql");
    cmd.assert().failure();
}

#[test]
fn test_cli_errors_render_control_characters_inertly() {
    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg("missing\x1b[2J.sql")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);

    assert!(!stderr.contains('\x1b'));
    assert!(stderr.contains("\\u{1b}[2J"), "stderr was: {stderr}");
}

#[test]
fn test_cli_lint_invalid_cache() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE t (id int);").unwrap();

    let mut corrupted_cache = tempfile::NamedTempFile::new().unwrap();
    writeln!(corrupted_cache, "invalid json data").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--cache")
        .arg(corrupted_cache.path());
    cmd.assert().failure();
}

#[test]
fn test_cli_rejects_semantically_contradictory_cache() {
    let mut invalid = crate::common::synced_cache();
    invalid.schemas.insert(
        "app".to_string(),
        SchemaState {
            name: "other".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(invalid), config).unwrap();
    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    encoder.write_all(CACHE_MAGIC).unwrap();
    encoder.write_all(&encoded).unwrap();
    encoder.finish().unwrap();
    let cache = tempfile::NamedTempFile::new().unwrap();
    fs::write(cache.path(), compressed).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(cache.path())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        stderr.contains("schema cache key 'app' disagrees with embedded identity 'other'"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_cli_rejects_authenticated_semantically_contradictory_cache() {
    let mut invalid = crate::common::synced_cache();
    invalid.schemas.insert(
        "app".to_string(),
        SchemaState {
            name: "other".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(invalid), config).unwrap();
    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    encoder.write_all(CACHE_MAGIC).unwrap();
    encoder.write_all(&encoded).unwrap();
    encoder.finish().unwrap();

    let key = [0x2au8; 32];
    let nonce_bytes = [0x17u8; 24];
    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let nonce = XNonce::try_from(nonce_bytes.as_slice()).unwrap();
    let ciphertext = cipher.encrypt(&nonce, compressed.as_ref()).unwrap();
    let mut envelope = b"SMENC001".to_vec();
    envelope.extend_from_slice(&nonce_bytes);
    envelope.extend_from_slice(&ciphertext);

    let cache = tempfile::NamedTempFile::new().unwrap();
    fs::write(cache.path(), envelope).unwrap();
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "cache_encryption = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .env("SAFE_MIGRATE_CACHE_KEY", "2a".repeat(32))
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(cache.path())
        .arg("--config")
        .arg(config_file.path())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        stderr.contains("schema cache key 'app' disagrees with embedded identity 'other'"),
        "unexpected stderr: {stderr}"
    );
    assert!(!stderr.contains(&"2a".repeat(32)));
}

#[test]
fn test_cli_rejects_malformed_cache_payload() {
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(Default::default()), config)
            .unwrap();
    // Preserve the current enum discriminant, then corrupt the payload.
    let mut malicious = encoded[..1].to_vec();
    malicious.push(252);
    malicious.extend_from_slice(&300_000_000u32.to_le_bytes());

    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    encoder.write_all(CACHE_MAGIC).unwrap();
    encoder.write_all(&malicious).unwrap();
    encoder.finish().unwrap();

    let mut cache = tempfile::NamedTempFile::new().unwrap();
    cache.write_all(&compressed).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(cache.path());
    let output = cmd.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("corrupted (bincode)"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_cli_rejects_trailing_data_after_streamed_cache_decode() {
    let config = bincode::config::standard().with_variable_int_encoding();
    let encoded =
        bincode::serde::encode_to_vec(DbCacheVersioned::current(Default::default()), config)
            .unwrap();

    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    encoder.write_all(CACHE_MAGIC).unwrap();
    encoder.write_all(&encoded).unwrap();
    encoder.write_all(b"trailing-data").unwrap();
    encoder.finish().unwrap();

    let mut cache = tempfile::NamedTempFile::new().unwrap();
    cache.write_all(&compressed).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(cache.path())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        stderr.contains("trailing payload data"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_cache_inspect_rejects_unsupported_legacy_cache_without_exposing_its_version() {
    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    encoder.write_all(b"legacy unheadered cache").unwrap();
    encoder.finish().unwrap();

    let cache = tempfile::NamedTempFile::new().unwrap();
    fs::write(cache.path(), compressed).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(cache.path())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("unsupported cache format"));
    assert!(stderr.contains("safe-migrate sync"));
    assert!(!stderr.contains("V1"));
    assert!(!stderr.contains("V2"));
}

#[test]
fn test_cache_inspect_rejects_headered_legacy_caches() {
    for (header, internal_label) in [
        (b"SMCACHE03".as_slice(), "V3"),
        (b"SMCACHE05".as_slice(), "V5"),
        (b"SMCACHE12".as_slice(), "V12"),
    ] {
        let mut compressed = Vec::new();
        let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
        encoder.write_all(header).unwrap();
        encoder.write_all(b"legacy payload").unwrap();
        encoder.finish().unwrap();
        let cache = tempfile::NamedTempFile::new().unwrap();
        fs::write(cache.path(), compressed).unwrap();

        let mut cmd = crate::common::safe_migrate_command();
        let assert = cmd
            .arg("cache")
            .arg("inspect")
            .arg("--cache")
            .arg(cache.path())
            .arg("--json")
            .assert()
            .failure();
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
        assert!(stderr.contains("unsupported cache format"));
        assert!(stderr.contains("safe-migrate sync"));
        let diagnostic = stderr
            .split_once(" uses an unsupported cache format")
            .map_or(stderr.as_ref(), |(_, diagnostic)| diagnostic);
        assert!(
            !diagnostic.contains(internal_label),
            "diagnostic exposed internal cache version: {stderr}"
        );
    }
}

#[test]
fn test_cache_inspect_rejects_unknown_unheadered_cache_generically() {
    let mut compressed = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut compressed, 3).unwrap();
    encoder.write_all(&[4, 0, 0, 0]).unwrap();
    encoder.finish().unwrap();

    let cache = tempfile::NamedTempFile::new().unwrap();
    fs::write(cache.path(), compressed).unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(cache.path())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("unsupported cache format"));
    assert!(stderr.contains("safe-migrate sync"));
    assert!(!stderr.contains("V6"));
}

#[test]
fn test_cli_sync_no_db_url() {
    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("sync");
    // Ensure DATABASE_URL is not set
    cmd.env_remove("DATABASE_URL");
    cmd.assert().failure();
}

#[test]
fn test_cache_inspect_outputs_a_redacted_json_summary() {
    let temp_dir = tempfile::tempdir().unwrap();
    let cache_path = temp_dir.path().join("baseline.cache");
    write_fresh_cache(&cache_path);

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(&cache_path)
        .arg("--json")
        .assert()
        .success();
    let report = parse_json_stdout(assert.get_output());

    assert_eq!(report["path"], cache_path.display().to_string());
    assert_eq!(report["format_version"], 15);
    assert_eq!(report["encrypted"], false);
    assert_eq!(report["coverage"]["schema_scope"], "all_non_system");
    assert!(report["coverage"]["families"].is_array());
    assert!(
        report["coverage"]["families"]
            .as_array()
            .is_some_and(|families| families.iter().any(|family| family == "relations"))
    );
    assert_eq!(report["observed_settings"]["lock_timeout_ms"], 0);
    assert_eq!(report["observed_settings"]["statement_timeout_ms"], 0);
    assert!(report["contents"]["relations"].is_number());
    assert!(report["contents"]["columns"].is_number());
    assert!(report["contents"]["roles"].is_number());
    assert!(report["contents"]["schemas"].is_number());
    assert!(report["contents"]["constraint_keys"].is_number());
    assert!(report["contents"]["sequences"].is_number());
    assert!(report["contents"]["functions"].is_number());
    assert!(report["contents"]["procedures"].is_number());
    assert!(report["contents"]["aggregates"].is_number());
    assert!(report["contents"]["window_functions"].is_number());
    assert!(report["contents"]["publications"].is_number());
    assert!(report["contents"]["subscriptions"].is_number());
    assert!(report.get("relation_names").is_none());
    assert!(report.get("database_url").is_none());
}

#[test]
fn test_cache_inspect_human_summary_discloses_redaction() {
    let temp_dir = tempfile::tempdir().unwrap();
    let cache_path = temp_dir.path().join("baseline.cache");
    write_fresh_cache(&cache_path);

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("cache")
        .arg("inspect")
        .arg("--cache")
        .arg(&cache_path)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(stdout.contains("Observed lock_timeout: 0 ms"));
    assert!(stdout.contains("Observed statement_timeout: 0 ms"));
    assert!(stdout.contains("Catalog coverage: schemas, relations"));
    assert!(stdout.contains("Contents (counts only):\n  Database objects\n"));
    assert!(stdout.contains("\n  Routines\n"));
    assert!(stdout.contains("\n  Replication\n"));
    assert!(stdout.contains("\n  Security and graph\n"));
    assert!(stdout.contains("    Window functions:"));
    assert!(stdout.contains(
        "    Relations:             1\n      Tables:              1\n      Views:               0\n      Materialized views:  0"
    ));
    assert!(!stdout.contains("relations ("));
    assert!(stdout.contains("Redaction: this summary intentionally omits"));
}

#[test]
fn test_cli_json_is_machine_clean_and_marks_missing_baseline_tainted() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE widgets (id bigint PRIMARY KEY);").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let output = assert.get_output();
    let report = parse_json_stdout(output);

    assert_eq!(report["schema_version"], 3);
    assert_eq!(report["confidence"], "Tainted");
    assert_eq!(report["baseline"]["status"], "unavailable");
    assert!(report["baseline"]["observed_settings"]["lock_timeout_ms"].is_null());
    assert!(report["baseline"]["observed_settings"]["statement_timeout_ms"].is_null());
    assert!(report["violations"].is_array());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("[ INFO ]"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--no-cache passed"));
}

#[test]
fn test_cli_no_cache_does_not_invent_schema_drift() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "ALTER TABLE widgets ADD COLUMN status text;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let report = parse_json_stdout(assert.get_output());

    assert_eq!(report["confidence"], "Tainted");
    assert!(
        report["violations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|violation| violation["rule_id"] != "schema-drift")
    );
}

#[test]
fn test_cli_no_cache_bypasses_configured_auto_sync() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE widgets (id bigint PRIMARY KEY);").unwrap();
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_sync = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--config")
        .arg(config_file.path())
        .arg("--no-cache")
        .arg("--json")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/not-used")
        .assert()
        .success();

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("bypasses configured automatic cache sync"));
    assert!(!stderr.contains("Automatic cache sync enabled"));
}

#[test]
fn test_cli_no_auto_sync_uses_cache_without_database_access() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("baseline.cache");
    write_fresh_cache(&cache_path);
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_sync = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg("live_tests/rule_01_irreversible-migration/safe_002_add_col.sql")
        .arg("--config")
        .arg(config_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .arg("--no-auto-sync")
        .arg("--json")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/not-used")
        .assert()
        .success();

    let output = assert.get_output();
    let report = parse_json_stdout(output);
    assert_eq!(report["baseline"]["auto_sync"], "bypassed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--no-auto-sync bypasses configured automatic cache sync"));
    assert!(!stderr.contains("Automatic cache sync enabled"));
}

#[test]
fn explicit_missing_config_is_an_error_for_lint_and_rules() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "SELECT 1;").unwrap();
    let missing = sql_file.path().with_extension("missing.toml");

    for command in ["lint", "rules"] {
        let mut cmd = crate::common::safe_migrate_command();
        cmd.arg(command);
        if command == "lint" {
            cmd.arg("--file").arg(sql_file.path()).arg("--no-cache");
        }
        cmd.arg("--config").arg(&missing);
        let output = cmd.output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to load configuration"));
    }
}

#[test]
fn lint_chain_rejects_a_directory_without_sql_files() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("README.txt"), "not a migration").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd
        .arg("lint-chain")
        .arg("--dir")
        .arg(directory.path())
        .arg("--no-cache")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("No .sql migration files found"));
}

#[test]
fn empty_configured_schema_scope_fails_before_auto_sync() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "SELECT 1;").unwrap();
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_sync = true\nschemas = []").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let output = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--config")
        .arg(config_file.path())
        .arg("--no-cache")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/not-used")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no schema name may be blank"));
}

#[test]
fn test_cli_auto_sync_failure_continues_without_a_cache() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE widgets (id bigint PRIMARY KEY);").unwrap();
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_sync = true").unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("missing.cache");

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--config")
        .arg(config_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .arg("--json")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/safe_migrate")
        .assert()
        .success();

    let output = assert.get_output();
    let report = parse_json_stdout(output);
    assert_eq!(report["confidence"], "Tainted");
    assert_eq!(report["baseline"]["status"], "unavailable");
    assert_eq!(report["baseline"]["auto_sync"], "failed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Automatic cache sync failed"));
    assert!(stderr.contains("No usable cache is available"));
}

#[test]
fn test_cli_auto_sync_failure_uses_the_previous_cache() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("baseline.cache");
    write_cache_with_timestamp(&cache_path, 0);

    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_sync = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg("live_tests/rule_01_irreversible-migration/safe_002_add_col.sql")
        .arg("--config")
        .arg(config_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .arg("--json")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/safe_migrate")
        .assert()
        .success();

    let output = assert.get_output();
    let report = parse_json_stdout(output);
    assert_eq!(report["confidence"], "Tainted");
    assert_eq!(report["baseline"]["status"], "stale");
    assert_eq!(report["baseline"]["auto_sync"], "failed");
    assert!(String::from_utf8_lossy(&output.stderr).contains("Continuing with the previous cache"));
}

#[test]
fn test_cli_auto_sync_failure_keeps_fresh_cache_confidence_exact() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("fresh-baseline.cache");
    write_fresh_cache(&cache_path);

    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "auto_sync = true").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg("live_tests/rule_01_irreversible-migration/safe_002_add_col.sql")
        .arg("--config")
        .arg(config_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .arg("--json")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/safe_migrate")
        .assert()
        .success();

    let output = assert.get_output();
    let report = parse_json_stdout(output);
    assert_eq!(report["confidence"], "Exact");
    assert_eq!(report["baseline"]["status"], "available");
    assert_eq!(report["baseline"]["auto_sync"], "failed");
    assert_eq!(
        report["baseline"]["observed_settings"]["lock_timeout_ms"],
        0
    );
    assert_eq!(
        report["baseline"]["observed_settings"]["statement_timeout_ms"],
        0
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("Continuing with the previous cache"));
}

#[test]
fn test_cli_json_halt_is_json_and_uses_blocking_exit_status() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "DROP DATABASE production;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .code(2);
    let report = parse_json_stdout(assert.get_output());

    assert_eq!(report["verdict"], "HALT");
    assert_eq!(report["confidence"], "Tainted");
    let finding = report["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|violation| violation["rule_id"] == "drop-database" && violation["tier"] == "Tier1")
        .expect("drop-database finding");
    assert_eq!(
        finding["location"]["file"],
        sql_file.path().display().to_string()
    );
    assert_eq!(finding["location"]["line"], 1);
    assert_eq!(finding["location"]["column"], 1);
    assert_eq!(finding["statement_index"], 1);
    assert_eq!(report["rules"]["drop-database"], "Drop database");
    assert!(report["rules"]["drop-database"].get("impact").is_none());
    assert!(finding.get("rule_title").is_none());
    assert!(finding.get("impact").is_none());
    assert!(finding.get("dedup_key").is_none());
    assert!(finding.get("operation_kind").is_none());
    let rule_ids = report["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|violation| violation["rule_id"].as_str().unwrap())
        .collect::<std::collections::HashSet<_>>();
    assert!(rule_ids.contains("require-lock-timeout"));
    assert!(rule_ids.contains("require-statement-timeout"));
    assert_eq!(report["summary"]["total"], 3);
    assert_eq!(report["summary"]["tier1"], 1);
    assert_eq!(report["summary"]["tier2"], 2);
}

#[test]
fn test_cli_json_statement_index_counts_preceding_schema_neutral_statements() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "COMMENT ON TABLE widgets IS 'migration note';").unwrap();
    writeln!(sql_file, "DROP DATABASE production;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .code(2);
    let report = parse_json_stdout(assert.get_output());
    let finding = report["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|violation| violation["rule_id"] == "drop-database")
        .expect("drop-database finding");

    assert_eq!(finding["statement_index"], 2);
}

#[test]
fn test_cli_markdown_report_is_machine_clean_and_includes_location() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "DROP DATABASE production;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--markdown")
        .assert()
        .code(2);
    let output = assert.get_output();
    let markdown = String::from_utf8_lossy(&output.stdout);

    assert!(markdown.starts_with("# safe-migrate report\n"));
    assert!(markdown.contains("### HALT — Drop database (`drop-database`)"));
    assert!(markdown.contains("**Statement:** 1"));
    assert!(markdown.contains(&format!("`{}:1:1`", sql_file.path().display())));
    assert!(markdown.contains("## Rules"));
    assert!(markdown.contains("- `drop-database` — Drop database"));
    assert!(markdown.contains("## Baseline"));
    assert!(!markdown.contains("Analyzing migration"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Analyzing migration"));
}

#[test]
fn test_cli_chain_json_reports_the_source_file_for_findings() {
    let dir = tempfile::tempdir().unwrap();
    let migration = dir.path().join("002_drop_database.sql");
    fs::write(&migration, "DROP DATABASE production;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint-chain")
        .arg("--dir")
        .arg(dir.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .code(2);
    let report = parse_json_stdout(assert.get_output());
    let finding = report["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|violation| violation["rule_id"] == "drop-database")
        .expect("drop-database finding");
    assert_eq!(finding["location"]["file"], migration.display().to_string());
    assert_eq!(finding["location"]["line"], 1);
}

#[test]
fn test_cli_json_locations_preserve_offsets_through_execute_normalization() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "-- generated migration").unwrap();
    writeln!(sql_file, "EXECUTE 'DROP DATABASE production';").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let report = parse_json_stdout(assert.get_output());
    let finding = report["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|violation| violation["rule_id"] == "opaque-dynamic-sql")
        .expect("opaque dynamic SQL finding");

    assert_eq!(finding["location"]["line"], 2);
    assert_eq!(finding["location"]["column"], 1);
}

#[test]
fn test_cli_rejects_json_and_markdown_together() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE widgets (id bigint PRIMARY KEY);").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--json")
        .arg("--markdown")
        .assert()
        .failure();
}

#[test]
fn test_cli_tier2_findings_exit_zero_in_every_output_mode() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("baseline.cache");
    write_fresh_cache(&cache_path);
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "LOCK TABLE test_table IN EXCLUSIVE MODE;").unwrap();

    for mode in [None, Some("--json"), Some("--markdown")] {
        let mut cmd = crate::common::safe_migrate_command();
        cmd.arg("lint")
            .arg("--file")
            .arg(sql_file.path())
            .arg("--cache")
            .arg(&cache_path)
            .arg("--no-auto-sync");
        if let Some(mode) = mode {
            cmd.arg(mode);
        }
        let assert = cmd.assert().success();
        let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
        assert!(
            stdout.contains("CAUTIOUS"),
            "{mode:?} output should keep the Tier 2 verdict: {stdout}"
        );
    }

    let reports = tempfile::tempdir().unwrap();
    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .arg("--no-auto-sync")
        .arg("--report-dir")
        .arg(reports.path())
        .assert()
        .success();
    assert!(assert.get_output().stdout.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(reports.path().join("safe-migrate-report.json")).unwrap())
            .expect("valid JSON report");
    assert_eq!(report["verdict"], "CAUTIOUS");
}

#[test]
fn test_cli_report_dir_writes_both_reports_in_one_pass() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "DROP DATABASE production;").unwrap();
    let reports = tempfile::tempdir().unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--report-dir")
        .arg(reports.path())
        .assert()
        .code(2);

    let output = assert.get_output();
    assert!(
        output.stdout.is_empty(),
        "report-dir mode must not duplicate reports on stdout"
    );

    let json_path = reports.path().join("safe-migrate-report.json");
    let markdown_path = reports.path().join("safe-migrate-report.md");
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&json_path).unwrap()).expect("valid JSON report");
    let markdown = fs::read_to_string(&markdown_path).unwrap();

    assert_eq!(report["verdict"], "HALT");
    let violations = report["violations"].as_array().unwrap();
    assert!(
        violations
            .iter()
            .any(|violation| violation["rule_id"] == "drop-database")
    );
    assert!(markdown.contains("**Verdict:** HALT"));
    assert_eq!(
        markdown.matches("### HALT").count(),
        violations
            .iter()
            .filter(|violation| violation["tier"] == "Tier1")
            .count()
    );
}

#[test]
fn test_cli_output_modes_agree_on_findings_and_skipped_checks() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        sql_file,
        "DROP TABLE missing_table;\nDROP DATABASE production;"
    )
    .unwrap();

    let run = |mode: Option<&str>| {
        let mut cmd = crate::common::safe_migrate_command();
        cmd.arg("lint")
            .arg("--file")
            .arg(sql_file.path())
            .arg("--no-cache");
        if let Some(mode) = mode {
            cmd.arg(mode);
        }
        cmd.output().unwrap()
    };
    let human = run(None);
    let json = run(Some("--json"));
    let markdown = run(Some("--markdown"));

    let report = parse_json_stdout(&json);
    let human = String::from_utf8_lossy(&human.stdout);
    let markdown = String::from_utf8_lossy(&markdown.stdout);
    let violations = report["violations"].as_array().unwrap();

    let rule_ids: std::collections::BTreeSet<&str> = violations
        .iter()
        .map(|violation| violation["rule_id"].as_str().unwrap())
        .collect();
    for rule_id in &rule_ids {
        assert!(
            human.contains(&format!("({rule_id})")) || human.contains(&format!("] {rule_id}")),
            "human output is missing rule '{rule_id}': {human}"
        );
        assert!(
            markdown.contains(&format!("`{rule_id}`")),
            "markdown output is missing rule '{rule_id}': {markdown}"
        );
    }

    for (tier, label) in [("Tier1", "HALT"), ("Tier2", "WARN"), ("Tier3", "SAFE")] {
        let count = violations
            .iter()
            .filter(|violation| violation["tier"] == tier)
            .count();
        assert!(
            human.contains(&format!("{label}: {count}")),
            "human output disagrees on {tier} count: {human}"
        );
        assert!(
            markdown.contains(&format!("| {label} (Tier {}) | {count} |", &tier[4..])),
            "markdown output disagrees on {tier} count: {markdown}"
        );
    }

    let skipped = report["not_evaluated"].as_array().unwrap();
    assert!(
        human.contains(&format!("Checks not evaluated ({})", skipped.len())),
        "human output disagrees on skipped-check count: {human}"
    );
    assert!(
        markdown.contains(&format!("{} checks were not evaluated", skipped.len())),
        "markdown output disagrees on skipped-check count: {markdown}"
    );
    let causes: std::collections::BTreeSet<&str> = skipped
        .iter()
        .map(|entry| entry["cause"].as_str().unwrap())
        .collect();
    for cause in causes {
        assert!(
            human.contains(&format!("   - {cause}")),
            "human output is missing skip cause '{cause}': {human}"
        );
        assert!(
            markdown.contains(&format!("| `{cause}` |")),
            "markdown output is missing skip cause '{cause}': {markdown}"
        );
    }
}

#[test]
fn test_cli_rejects_report_dir_with_stdout_modes() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE widgets (id bigint PRIMARY KEY);").unwrap();
    let reports = tempfile::tempdir().unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--json")
        .arg("--report-dir")
        .arg(reports.path())
        .assert()
        .code(2);

    let output = assert.get_output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot be used together")
            || stderr.contains("conflict")
            || stderr.contains("cannot be used with"),
        "expected mutual exclusion error in stderr: {stderr}"
    );
}

#[test]
fn test_cli_human_halt_uses_blocking_exit_status() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "DROP DATABASE production;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    cmd.arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .assert()
        .code(2);
}

#[test]
fn test_cli_human_report_renders_checks_that_did_not_run() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("scoped.cache");
    write_scoped_cache(&cache_path);

    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "DROP TABLE public.secret_table CASCADE;").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .assert()
        .code(2);

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(stdout.contains("Checks not evaluated ("), "{stdout}");
    assert!(stdout.contains("rules  : "), "{stdout}");
    assert!(stdout.contains("remedy : "), "{stdout}");
}

#[test]
fn test_cli_human_report_without_findings_still_renders_skipped_checks() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("scoped.cache");
    write_scoped_cache(&cache_path);

    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        sql_file,
        "UPDATE public.secret_table SET x = 1 WHERE id = 1;"
    )
    .unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(stdout.contains("No violations detected."), "{stdout}");
    assert!(stdout.contains("Checks not evaluated ("), "{stdout}");
    assert!(stdout.contains("SUMMARY"), "{stdout}");
}

#[test]
fn test_cli_interactive_without_findings_still_reports_skipped_checks() {
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_path = cache_dir.path().join("scoped.cache");
    write_scoped_cache(&cache_path);

    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        sql_file,
        "UPDATE public.secret_table SET x = 1 WHERE id = 1;"
    )
    .unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--cache")
        .arg(&cache_path)
        .arg("--interactive")
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(stdout.contains("No findings found!"), "{stdout}");
    assert!(stdout.contains("Checks not evaluated ("), "{stdout}");
}

#[test]
fn test_cli_chain_json_is_machine_clean() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("001_create_widgets.sql"),
        "CREATE TABLE widgets (id bigint PRIMARY KEY);",
    )
    .unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint-chain")
        .arg("--dir")
        .arg(dir.path())
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let output = assert.get_output();
    let report = parse_json_stdout(output);

    assert_eq!(report["schema_version"], 3);
    assert_eq!(report["confidence"], "Tainted");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Analyzing migration"));
}

#[test]
fn test_cli_rejects_json_and_interactive_together() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(sql_file, "CREATE TABLE widgets (id bigint PRIMARY KEY);").unwrap();

    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--json")
        .arg("--interactive")
        .assert()
        .failure();

    assert!(String::from_utf8_lossy(&assert.get_output().stderr).contains("cannot be used with"));
}

#[test]
fn test_cli_framework_preset_and_override_flags() {
    let mut sql_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        sql_file,
        "SET lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_users_email ON users (email);"
    )
    .unwrap();

    // --framework prisma implies assume_in_transaction = true -> Tier 1 exit code 2
    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--framework")
        .arg("prisma")
        .arg("--json")
        .assert()
        .code(2);
    let report = parse_json_stdout(assert.get_output());
    assert_eq!(report["verdict"], "HALT");
    assert!(
        report["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "concurrent-in-transaction" && v["tier"] == "Tier1")
    );

    // Explicit --no-assume-in-transaction overrides --framework prisma -> exit code 0
    let mut cmd_override = crate::common::safe_migrate_command();
    let assert_override = cmd_override
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--framework")
        .arg("prisma")
        .arg("--no-assume-in-transaction")
        .arg("--json")
        .assert()
        .success();
    let report_override = parse_json_stdout(assert_override.get_output());
    assert_eq!(report_override["verdict"], "CAUTIOUS");
    assert!(
        !report_override["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "concurrent-in-transaction")
    );

    // Unknown framework preset fails with helpful error message.
    let mut cmd_invalid = crate::common::safe_migrate_command();
    let assert_invalid = cmd_invalid
        .arg("lint")
        .arg("--file")
        .arg(sql_file.path())
        .arg("--no-cache")
        .arg("--framework")
        .arg("not-a-framework")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert_invalid.get_output().stderr);
    assert!(
        stderr.contains("unknown framework preset 'not-a-framework'"),
        "{stderr}"
    );
}

#[test]
fn test_cli_strict_lock_timeout_and_toml_override() {
    let dir = tempfile::tempdir().unwrap();
    let sql_path = dir.path().join("001_alter_users.sql");
    fs::write(&sql_path, "ALTER TABLE users ADD COLUMN nickname text;").unwrap();

    // --strict-lock-timeout escalates missing lock_timeout on ALTER TABLE to Tier 1 (exit 2)
    let mut cmd = crate::common::safe_migrate_command();
    let assert = cmd
        .arg("lint")
        .arg("--file")
        .arg(&sql_path)
        .arg("--no-cache")
        .arg("--strict-lock-timeout")
        .arg("--json")
        .assert()
        .code(2);
    let report = parse_json_stdout(assert.get_output());
    assert_eq!(report["verdict"], "HALT");
    assert!(
        report["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "require-lock-timeout" && v["tier"] == "Tier1")
    );

    // safe-migrate.toml strict_lock_timeout = true overridden by --no-strict-lock-timeout
    let cfg_path = dir.path().join("safe-migrate.toml");
    fs::write(
        &cfg_path,
        "strict_lock_timeout = true
",
    )
    .unwrap();

    let mut cmd_toml = crate::common::safe_migrate_command();
    cmd_toml
        .arg("lint")
        .arg("--file")
        .arg(&sql_path)
        .arg("--config")
        .arg(&cfg_path)
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .code(2);

    let mut cmd_no_strict = crate::common::safe_migrate_command();
    let assert_no_strict = cmd_no_strict
        .arg("lint")
        .arg("--file")
        .arg(&sql_path)
        .arg("--config")
        .arg(&cfg_path)
        .arg("--no-cache")
        .arg("--no-strict-lock-timeout")
        .arg("--json")
        .assert()
        .success();
    let report_no_strict = parse_json_stdout(assert_no_strict.get_output());
    assert_eq!(report_no_strict["verdict"], "CAUTIOUS");
    assert!(
        report_no_strict["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "require-lock-timeout" && v["tier"] == "Tier2")
    );
}

#[test]
fn test_cli_lint_chain_prisma_and_diesel_layouts() {
    // 1. Prisma layout: auto-detected from <timestamp>_<name>/migration.sql
    let prisma_dir = tempfile::tempdir().unwrap();
    let prisma_root = prisma_dir.path().canonicalize().unwrap();
    fs::write(
        prisma_root.join("migration_lock.toml"),
        "provider = \"postgresql\"\n",
    )
    .unwrap();
    let m1 = prisma_root.join("20250101000000_init");
    let m2 = prisma_root.join("20250102000000_add_idx");
    fs::create_dir_all(&m1).unwrap();
    fs::create_dir_all(&m2).unwrap();
    fs::write(
        m1.join("migration.sql"),
        "CREATE TABLE IF NOT EXISTS public.accounts (id BIGINT PRIMARY KEY, email TEXT);",
    )
    .unwrap();
    fs::write(
        m2.join("migration.sql"),
        "BEGIN;\nCREATE INDEX CONCURRENTLY idx_legacy_orders_email ON public.legacy_orders (email);\nCOMMIT;",
    )
    .unwrap();

    let mut cmd_prisma = crate::common::safe_migrate_command();
    let assert_prisma = cmd_prisma
        .arg("lint-chain")
        .arg("--dir")
        .arg(&prisma_root)
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .code(2);
    let report_prisma = parse_json_stdout(assert_prisma.get_output());
    assert_eq!(report_prisma["verdict"], "HALT");
    assert!(
        report_prisma["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| {
                v["rule_id"] == "concurrent-in-transaction"
                    && v["location"]["file"].as_str().is_some_and(|f| {
                        f.replace('\\', "/")
                            .ends_with("20250102000000_add_idx/migration.sql")
                    })
            })
    );
    let stderr_prisma = String::from_utf8_lossy(&assert_prisma.get_output().stderr);
    assert!(
        stderr_prisma.contains("(layout: prisma)"),
        "expected prisma layout in stderr, got: {stderr_prisma}"
    );

    // 2. Diesel layout: collects only up.sql and ignores destructive down.sql
    let diesel_dir = tempfile::tempdir().unwrap();
    let diesel_root = diesel_dir.path().canonicalize().unwrap();
    let d1 = diesel_root.join("2025-01-01-000001_init");
    let d2 = diesel_root.join("2025-01-02-000001_add_note");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    fs::write(
        d1.join("up.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE TABLE IF NOT EXISTS public.items (id BIGINT PRIMARY KEY);",
    )
    .unwrap();
    // Destructive down.sql must NOT be linted (would trigger drop-table Tier1 HALT).
    fs::write(d1.join("down.sql"), "DROP TABLE public.legacy_items;").unwrap();
    fs::write(
        d2.join("up.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nALTER TABLE public.items ADD COLUMN IF NOT EXISTS note TEXT;",
    )
    .unwrap();
    fs::write(
        d2.join("down.sql"),
        "ALTER TABLE public.legacy_items DROP COLUMN note;",
    )
    .unwrap();

    let mut cmd_diesel = crate::common::safe_migrate_command();
    let assert_diesel = cmd_diesel
        .arg("lint-chain")
        .arg("--dir")
        .arg(&diesel_root)
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let report_diesel = parse_json_stdout(assert_diesel.get_output());
    assert!(
        report_diesel["violations"].as_array().unwrap().is_empty(),
        "down.sql should be excluded from Diesel lint-chain: {report_diesel}"
    );
    let stderr_diesel = String::from_utf8_lossy(&assert_diesel.get_output().stderr);
    assert!(
        stderr_diesel.contains("(layout: diesel)"),
        "expected diesel layout in stderr, got: {stderr_diesel}"
    );
}

#[test]
fn test_cli_lint_chain_drizzle_supabase_and_flyway_layouts() {
    // 1. Drizzle v0 layout: ignores meta/ directory
    let drizzle_dir = tempfile::tempdir().unwrap();
    let drizzle_root = drizzle_dir.path().canonicalize().unwrap();
    let meta = drizzle_root.join("meta");
    fs::create_dir_all(&meta).unwrap();
    fs::write(meta.join("_journal.json"), "{}").unwrap();
    fs::write(meta.join("bad.sql"), "DROP TABLE public.prod_users;").unwrap();
    fs::write(
        drizzle_root.join("0000_init.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE TABLE IF NOT EXISTS public.notes (id BIGINT PRIMARY KEY);",
    )
    .unwrap();

    let mut cmd_drizzle = crate::common::safe_migrate_command();
    let assert_drizzle = cmd_drizzle
        .arg("lint-chain")
        .arg("--dir")
        .arg(&drizzle_root)
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let report_drizzle = parse_json_stdout(assert_drizzle.get_output());
    assert!(
        report_drizzle["violations"].as_array().unwrap().is_empty(),
        "meta/bad.sql should be excluded from Drizzle lint-chain: {report_drizzle}"
    );
    let stderr_drizzle = String::from_utf8_lossy(&assert_drizzle.get_output().stderr);
    assert!(
        stderr_drizzle.contains("(layout: drizzle)"),
        "expected drizzle layout in stderr, got: {stderr_drizzle}"
    );

    // 2. Supabase explicit layout
    let supa_dir = tempfile::tempdir().unwrap();
    let supa_root = supa_dir.path().canonicalize().unwrap();
    fs::write(
        supa_root.join("20250101000000_init.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE TABLE IF NOT EXISTS public.profiles (id BIGINT PRIMARY KEY);",
    )
    .unwrap();
    let mut cmd_supa = crate::common::safe_migrate_command();
    let assert_supa = cmd_supa
        .arg("lint-chain")
        .arg("--dir")
        .arg(&supa_root)
        .arg("--layout")
        .arg("supabase")
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let report_supa = parse_json_stdout(assert_supa.get_output());
    assert!(report_supa["violations"].as_array().unwrap().is_empty());
    let stderr_supa = String::from_utf8_lossy(&assert_supa.get_output().stderr);
    assert!(
        stderr_supa.contains("(layout: supabase)"),
        "expected supabase layout in stderr, got: {stderr_supa}"
    );

    // 3. Flyway layout: recursive V*__*.sql numeric ordering, R__*.sql last, U*__*.sql excluded
    let flyway_dir = tempfile::tempdir().unwrap();
    let flyway_root = flyway_dir.path().canonicalize().unwrap();
    let sub = flyway_root.join("repeatable");
    fs::create_dir_all(&sub).unwrap();
    // V2 creates the table, V10 alters it (numeric order V2 < V10, unlike lexicographical "V10" < "V2")
    fs::write(
        flyway_root.join("V2__create_events.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE TABLE IF NOT EXISTS public.events (id BIGINT PRIMARY KEY);",
    )
    .unwrap();
    fs::write(
        flyway_root.join("V10__add_payload.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nALTER TABLE public.events ADD COLUMN IF NOT EXISTS payload JSONB;",
    )
    .unwrap();
    // Undo migration must be excluded (would trigger Tier 1 HALT if linted).
    fs::write(
        flyway_root.join("U10__undo_payload.sql"),
        "DROP TABLE public.legacy_events;",
    )
    .unwrap();
    // Repeatable migration runs after V10 and references payload added in V10.
    fs::write(
        sub.join("R__events_view.sql"),
        "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE OR REPLACE VIEW public.v_events AS SELECT id, payload FROM public.events;",
    )
    .unwrap();

    let mut cmd_flyway = crate::common::safe_migrate_command();
    let assert_flyway = cmd_flyway
        .arg("lint-chain")
        .arg("--dir")
        .arg(&flyway_root)
        .arg("--no-cache")
        .arg("--json")
        .assert()
        .success();
    let report_flyway = parse_json_stdout(assert_flyway.get_output());
    assert!(
        report_flyway["violations"].as_array().unwrap().is_empty(),
        "expected clean Flyway chain with U10 excluded and V2 -> V10 -> R__ order: {report_flyway}"
    );
    let stderr_flyway = String::from_utf8_lossy(&assert_flyway.get_output().stderr);
    assert!(
        stderr_flyway.contains("(layout: flyway)"),
        "expected flyway layout in stderr, got: {stderr_flyway}"
    );
}

fn build_demo_cache() -> safe_migrate::_internal::db::cache::DbCache {
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::role::RoleState;

    let mut cache = crate::common::synced_cache();
    cache.pg_version_num = Some(160_004);
    cache.search_path = vec!["public".to_string()];
    cache.metadata.created_at_unix_secs = Some(1_700_000_000);
    cache.metadata.source_database = Some("demo_app".to_string());
    cache.metadata.source_role = Some("postgres".to_string());
    cache.metadata.source_session_role = Some("postgres".to_string());
    cache.metadata.source_search_path = Some(vec!["public".to_string()]);
    cache.metadata.source_existing_schemas = Some(vec!["public".to_string()]);
    cache.metadata.schemas = Some(vec!["public".to_string()]);
    cache.coverage = CatalogCoverage::for_families(
        SchemaCoverage::from_sync_scope(Some(&["public".to_string()])),
        CatalogFamily::ALL,
    );
    cache.schemas.insert(
        "public".to_string(),
        SchemaState {
            name: "public".to_string(),
            owner: ObjectId::new("", "postgres"),
            generation: 0,
        },
    );
    cache.roles.insert(
        ObjectId::new("", "postgres"),
        RoleState {
            id: ObjectId::new("", "postgres"),
            can_login: true,
            is_superuser: true,
            inherits: true,
            member_of: Vec::new(),
            can_administer_membership: Vec::new(),
            can_inherit_from: Vec::new(),
            can_set_role_to: Vec::new(),
        },
    );

    let owner = ObjectId::new("", "postgres");
    let analyzed_at = Some("2026-12-01T00:00:00Z".to_string());

    let users_id = ObjectId::new("public", "users");
    let mut users = RelationState::new(
        users_id.clone(),
        owner.clone(),
        0,
        Some(500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    users.last_analyze.clone_from(&analyzed_at);
    users.columns = vec![
        Column::migration_created("id".to_string(), Some("bigint".to_string()), false, None),
        Column::migration_created("email".to_string(), Some("text".to_string()), false, None),
        Column::migration_created(
            "status".to_string(),
            Some("character varying".to_string()),
            false,
            None,
        ),
        Column::migration_created(
            "created_at".to_string(),
            Some("timestamp with time zone".to_string()),
            false,
            None,
        ),
    ];
    cache.insert_baseline(users_id, users);

    let orders_id = ObjectId::new("public", "orders");
    let mut orders = RelationState::new(
        orders_id.clone(),
        owner,
        0,
        Some(2_500_000),
        RelationKind::Table,
        Persistence::Permanent,
        0,
    );
    orders.last_analyze = analyzed_at;
    orders.columns = vec![
        Column::migration_created("id".to_string(), Some("bigint".to_string()), false, None),
        Column::migration_created(
            "user_id".to_string(),
            Some("bigint".to_string()),
            false,
            None,
        ),
        Column::migration_created(
            "total_cents".to_string(),
            Some("integer".to_string()),
            false,
            None,
        ),
        Column::migration_created(
            "created_at".to_string(),
            Some("timestamp with time zone".to_string()),
            false,
            None,
        ),
    ];
    cache.insert_baseline(orders_id, orders);

    cache
}

#[test]
#[ignore = "run explicitly when bumping cache format to refresh examples/demo/.safe-migrate.cache"]
fn regenerate_demo_cache() {
    let demo_cache = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("demo")
        .join(".safe-migrate.cache");
    write_cache_file(&demo_cache, build_demo_cache());
}

#[cfg(test)]
fn build_hero_demo_cache(
    orders_rows: u64,
    users_rows: u64,
) -> safe_migrate::_internal::db::cache::DbCache {
    use safe_migrate::_internal::db::cache::IndexCache;
    use safe_migrate::_internal::model::column::Column;
    use safe_migrate::_internal::model::index::{IndexDefinition, IndexPredicate, index_keys};

    let mut cache = build_demo_cache();
    // Leave pg_version_num unset so the browser playground's PG 14-19 selector
    // controls `assume_pg_version` without duplicating presets per PG major.
    cache.pg_version_num = None;
    cache.metadata.created_at_unix_secs = Some(1_796_981_770);

    let users_id = ObjectId::new("public", "users");
    if let Some(users) = cache.relations.get_mut(&users_id) {
        users.estimated_rows = Some(users_rows);
    }

    let orders_id = ObjectId::new("public", "orders");
    if let Some(orders) = cache.relations.get_mut(&orders_id) {
        orders.estimated_rows = Some(orders_rows);
        // Add an unindexed `status` column for the unindexed-DML hero scenario.
        orders.columns.insert(
            2,
            Column::migration_created("status".to_string(), Some("text".to_string()), false, None),
        );
    }

    let btree_pk = |index_name: &str, table_id: &ObjectId, col: &str| IndexCache {
        index_id: ObjectId::new("public", index_name),
        table_id: table_id.clone(),
        definition: IndexDefinition {
            method: Some("btree".into()),
            keys: index_keys(vec![col.to_string()]),
            included: index_keys(Vec::new()),
            expression_keys: 0,
            unique: true,
            nulls_not_distinct: Some(false),
            predicate: IndexPredicate::None,
            unestablished: false,
            valid: true,
            ready: true,
            live: true,
        },
        dependency_columns: vec![col.to_string()],
        dependency_columns_known: true,
        is_immediate: true,
    };

    cache.indexes.push(btree_pk("users_pkey", &users_id, "id"));
    cache
        .indexes
        .push(btree_pk("users_email_idx", &users_id, "email"));
    cache
        .indexes
        .push(btree_pk("orders_pkey", &orders_id, "id"));

    cache
}

#[test]
#[ignore = "run explicitly when bumping cache format to refresh crates/safe-migrate-wasm/presets/*.smcache15"]
fn regenerate_wasm_presets() {
    use safe_migrate::_internal::db::cache::{CACHE_MAGIC, DbCacheVersioned, ValidatedDbCache};
    use safe_migrate::api::{Baseline, Config};

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let presets_dir = root
        .join("crates")
        .join("safe-migrate-wasm")
        .join("presets");
    std::fs::create_dir_all(&presets_dir).expect("create wasm presets directory");

    let codec = bincode::config::standard().with_variable_int_encoding();
    let stops: &[(&str, u64, u64)] = &[
        ("demo_50.smcache15", 50, 50),
        ("demo_1k.smcache15", 1_000, 500),
        ("demo_50k.smcache15", 50_000, 25_000),
        ("demo_100k.smcache15", 100_000, 50_000),
        ("demo_1m.smcache15", 1_000_000, 250_000),
        ("demo_10m.smcache15", 10_000_000, 500_000),
    ];

    for (filename, orders_rows, users_rows) in stops {
        let cache = build_hero_demo_cache(*orders_rows, *users_rows);
        ValidatedDbCache::try_new(cache.clone()).expect("hero demo cache must validate");
        let versioned = DbCacheVersioned::current(cache);
        let mut bytes = Vec::from(CACHE_MAGIC);
        let payload =
            bincode::serde::encode_to_vec(&versioned, codec).expect("encode SMCACHE15 preset");
        bytes.extend_from_slice(&payload);
        let baseline = Baseline::from_uncompressed_bytes(&bytes)
            .expect("generated SMCACHE15 preset must decode cleanly");
        assert!(baseline.is_available());
        std::fs::write(presets_dir.join(filename), &bytes).expect("write hero preset");
        eprintln!("wrote {filename}: {} bytes", bytes.len());
    }

    let live_cache_path = root.join("live_tests").join(".safe-migrate.cache");
    let rules_baseline = Baseline::load(&live_cache_path, &Config::default())
        .expect("load live_tests/.safe-migrate.cache");
    let rules_bytes = rules_baseline
        .to_uncompressed_bytes()
        .expect("serialize live_tests baseline as uncompressed SMCACHE15");
    Baseline::from_uncompressed_bytes(&rules_bytes)
        .expect("rules_catalog SMCACHE15 preset must decode cleanly");
    std::fs::write(presets_dir.join("rules_catalog.smcache15"), &rules_bytes)
        .expect("write rules_catalog preset");
    eprintln!("wrote rules_catalog.smcache15: {} bytes", rules_bytes.len());
}

#[test]
fn demo_cache_and_migrations_match_documented_verdicts() {
    let demo_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("demo");
    let demo_cache = demo_dir.join(".safe-migrate.cache");
    let demo_config = demo_dir.join("safe-migrate.toml");

    // 1. cache inspect must load the checked-in V13 demo snapshot cleanly.
    let inspect_out = crate::common::safe_migrate_command()
        .args(["cache", "inspect", "--cache"])
        .arg(&demo_cache)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .clone();
    let inspect_json = parse_json_stdout(&inspect_out);
    assert_eq!(inspect_json["source_database"], "demo_app");
    assert_eq!(inspect_json["postgresql_version_num"], 160_004);
    assert_eq!(inspect_json["contents"]["relations"], 2);

    // 2. 001_safe_migration.sql must pass cleanly (exit 0, SAFE).
    let safe_out = crate::common::safe_migrate_command()
        .args(["lint", "--cache"])
        .arg(&demo_cache)
        .arg("--config")
        .arg(&demo_config)
        .arg("--file")
        .arg(demo_dir.join("001_safe_migration.sql"))
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .clone();
    let safe_json = parse_json_stdout(&safe_out);
    assert_eq!(safe_json["verdict"], "SAFE");
    assert!(
        safe_json["violations"].as_array().unwrap().is_empty(),
        "expected zero violations for 001_safe_migration.sql: {safe_json}"
    );

    // 3. 002_blocking_index.sql must HALT (exit 2) with require-concurrent-index.
    let idx_out = crate::common::safe_migrate_command()
        .args(["lint", "--cache"])
        .arg(&demo_cache)
        .arg("--config")
        .arg(&demo_config)
        .arg("--file")
        .arg(demo_dir.join("002_blocking_index.sql"))
        .arg("--json")
        .assert()
        .code(2)
        .get_output()
        .clone();
    let idx_json = parse_json_stdout(&idx_out);
    assert_eq!(idx_json["verdict"], "HALT");
    assert!(
        idx_json["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "require-concurrent-index"),
        "expected require-concurrent-index in 002_blocking_index.sql: {idx_json}"
    );

    // 4. 003_dangerous_rewrite.sql must HALT (exit 2) with alter-column-type and unbounded-dml.
    let rewrite_out = crate::common::safe_migrate_command()
        .args(["lint", "--cache"])
        .arg(&demo_cache)
        .arg("--config")
        .arg(&demo_config)
        .arg("--file")
        .arg(demo_dir.join("003_dangerous_rewrite.sql"))
        .arg("--json")
        .assert()
        .code(2)
        .get_output()
        .clone();
    let rewrite_json = parse_json_stdout(&rewrite_out);
    assert_eq!(rewrite_json["verdict"], "HALT");
    let rule_ids: Vec<&str> = rewrite_json["violations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["rule_id"].as_str())
        .collect();
    assert!(
        rule_ids.contains(&"type-change-rewrite") && rule_ids.contains(&"unbounded-dml"),
        "expected type-change-rewrite and unbounded-dml in 003_dangerous_rewrite.sql, got {rule_ids:?}"
    );
}

#[test]
fn test_cli_lint_chain_file_list_nul_orders_flyway_v2_before_v10() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let migrations = root.join("migrations");
    fs::create_dir_all(&migrations).unwrap();

    let cache_path = root.join(".safe-migrate.cache");
    write_cache_file(&cache_path, build_demo_cache());

    // V2 creates a new table absent from the demo cache; V10 alters it.
    // Alphabetical sorting would place V10 before V2 and emit a false HALT
    // ("relation does not exist", Confidence: Exact).
    let v2 = migrations.join("V2__create_events.sql");
    let v10 = migrations.join("V10__alter_events.sql");
    fs::write(&v2, "CREATE TABLE public.events (id BIGINT PRIMARY KEY);").unwrap();
    fs::write(&v10, "ALTER TABLE public.events ADD COLUMN payload JSONB;").unwrap();

    // Put V10 before V2 in the NUL list (matching git diff -z alphabetical order).
    let nul_list = root.join("changed.nul");
    let mut nul_bytes = Vec::new();
    nul_bytes.extend_from_slice(b"migrations/V10__alter_events.sql");
    nul_bytes.push(0);
    nul_bytes.extend_from_slice(b"migrations/V2__create_events.sql");
    nul_bytes.push(0);
    fs::write(&nul_list, &nul_bytes).unwrap();

    let dir_out = crate::common::safe_migrate_command()
        .current_dir(&root)
        .args(["lint-chain", "--dir"])
        .arg(&migrations)
        .args(["--cache"])
        .arg(&cache_path)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .clone();
    let dir_json = parse_json_stdout(&dir_out);

    let files_out = crate::common::safe_migrate_command()
        .current_dir(&root)
        .args(["lint-chain", "--file"])
        .arg(&v2)
        .args(["--file"])
        .arg(&v10)
        .args(["--cache"])
        .arg(&cache_path)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .clone();
    let files_json = parse_json_stdout(&files_out);

    let nul_out = crate::common::safe_migrate_command()
        .current_dir(&root)
        .args(["lint-chain", "--file-list-nul"])
        .arg(&nul_list)
        .args(["--cache"])
        .arg(&cache_path)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .clone();
    let nul_json = parse_json_stdout(&nul_out);

    assert_eq!(dir_json["verdict"], "CAUTIOUS", "dir verdict: {dir_json}");
    assert_eq!(
        files_json["verdict"], "CAUTIOUS",
        "files verdict: {files_json}"
    );
    assert_eq!(
        nul_json["verdict"], "CAUTIOUS",
        "file-list-nul verdict: {nul_json}"
    );
    assert!(
        !nul_json["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["reason"]
                .as_str()
                .is_some_and(|r| r.contains("does not exist"))),
        "expected no false 'does not exist' violation in --file-list-nul: {nul_json}"
    );
}

#[cfg(unix)]
#[test]
fn cli_handles_broken_pipe_without_panicking() {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let tmp = tempfile::tempdir().unwrap();
    let sql = tmp.path().join("migration.sql");
    fs::write(
        &sql,
        "CREATE TABLE public.orders (id bigint PRIMARY KEY, note text);\n\
         ALTER TABLE public.orders ADD COLUMN extra text NOT NULL;\n",
    )
    .unwrap();
    let cache_path = tmp.path().join(".safe-migrate.cache");
    write_cache_file(&cache_path, build_demo_cache());

    let _ = crate::common::safe_migrate_command();
    let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("debug")
        .join(format!("safe-migrate{}", std::env::consts::EXE_SUFFIX));
    let cases: &[Vec<String>] = &[
        vec![
            "lint".into(),
            "--file".into(),
            sql.display().to_string(),
            "--cache".into(),
            cache_path.display().to_string(),
            "--json".into(),
        ],
        vec![
            "lint".into(),
            "--file".into(),
            sql.display().to_string(),
            "--cache".into(),
            cache_path.display().to_string(),
            "--markdown".into(),
        ],
        vec![
            "lint".into(),
            "--file".into(),
            sql.display().to_string(),
            "--cache".into(),
            cache_path.display().to_string(),
        ],
        vec![
            "cache".into(),
            "inspect".into(),
            "--cache".into(),
            cache_path.display().to_string(),
        ],
        vec![
            "cache".into(),
            "inspect".into(),
            "--cache".into(),
            cache_path.display().to_string(),
            "--json".into(),
        ],
    ];

    for args in cases {
        let mut child = Command::new(&bin)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Close the read end of stdout immediately so the child hits EPIPE.
        drop(child.stdout.take());
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let status = child.wait().unwrap();
        assert!(
            !stderr.contains("panicked at") && !stderr.contains("Broken pipe"),
            "args={args:?} panicked on broken pipe (status={status:?}): {stderr}"
        );
        assert!(
            matches!(status.code(), Some(0) | Some(2)),
            "args={args:?} expected clean exit (0 or 2) on broken pipe, got status={status:?}, stderr={stderr}"
        );
    }
}

#[test]
fn cli_rules_json_exposes_default_enabled_and_lint_validates_overrides_before_cache() {
    let rules_out = crate::common::safe_migrate_command()
        .args(["rules", "--rule", "require-primary-key", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let rules_json = parse_json_stdout(&rules_out);
    assert_eq!(rules_json["rules"][0]["id"], "require-primary-key");
    assert_eq!(rules_json["rules"][0]["default_enabled"], false);
    assert_eq!(rules_json["rules"][0]["effective"]["enabled"], false);

    let tmp = tempfile::tempdir().unwrap();
    let sql = tmp.path().join("001_init.sql");
    fs::write(&sql, "CREATE TABLE t (id INT);").unwrap();
    let bad_cache = tmp.path().join("corrupt.cache");
    fs::write(&bad_cache, b"not-a-valid-cache").unwrap();

    // Invalid --assume-pg-version must fail config validation before loading corrupt.cache.
    let err_out = crate::common::safe_migrate_command()
        .args([
            "lint",
            "--file",
            sql.to_str().unwrap(),
            "--cache",
            bad_cache.to_str().unwrap(),
            "--assume-pg-version",
            "130000",
        ])
        .assert()
        .failure()
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        stderr.contains("assume_pg_version"),
        "expected config validation error before cache load, got: {stderr}"
    );
}
