//! Thin `wasm-bindgen` wrapper around `safe-migrate` (`default-features = false`).
//!
//! All core logic lives in pure Rust functions so native `cargo test` verifies
//! analysis, preset decoding, and TOML config validation without a browser.

#![warn(missing_docs)]

pub mod presets;

use safe_migrate::api::{self, Config, Verdict};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Input payload accepted by [`analyze_sql`].
#[derive(Debug, Deserialize)]
pub struct AnalyzeRequest {
    /// Raw PostgreSQL migration SQL to analyze.
    pub sql: String,
    /// Virtual migration filename used in diagnostic locations.
    #[serde(default = "default_filename")]
    pub filename: String,
    /// Embedded baseline preset ID (see [`presets::PRESETS`]).
    #[serde(default = "default_preset")]
    pub preset: String,
    /// Optional PostgreSQL major version (`14`..=`19`) or server version number
    /// (`140000`..=`199999`) applied as `assume_pg_version`.
    #[serde(default)]
    pub pg_version: Option<u32>,
    /// Optional `safe-migrate.toml` contents parsed in memory via `toml::from_str`.
    #[serde(default)]
    pub config_toml: Option<String>,
}

/// Output payload returned by [`analyze_sql`].
#[derive(Debug, Serialize)]
pub struct AnalyzeResponse {
    /// Stable schema v3 JSON report emitted by `AnalysisOutcome::json()`.
    pub report_json: serde_json::Value,
    /// Pull-request Markdown report emitted by `AnalysisOutcome::markdown()`.
    pub markdown: String,
    /// Whether the verdict blocks deployment (`Verdict::Halt`).
    pub should_halt: bool,
    /// Canonical verdict label (`HALT`, `CAUTIOUS`, `SAFE WITH RISK`, `SAFE`).
    pub verdict: &'static str,
    /// Canonical deployment recommendation for this verdict and confidence.
    pub recommendation: &'static str,
    /// Preset identifier used for this run.
    pub preset: String,
    /// Effective PostgreSQL version number used during analysis, if known.
    pub effective_pg_version: Option<u32>,
}

fn default_filename() -> String {
    "migration.sql".to_string()
}

fn default_preset() -> String {
    "demo_10m".to_string()
}

fn normalize_pg_version(raw: u32) -> Result<u32, String> {
    if (14..=19).contains(&raw) {
        Ok(raw * 10_000)
    } else if (140_000..=199_999).contains(&raw) {
        Ok(raw)
    } else {
        Err(format!(
            "unsupported pg_version '{raw}': expected PostgreSQL major 14-19 or server version 140000-199999"
        ))
    }
}

fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Halt => "HALT",
        Verdict::Cautious => "CAUTIOUS",
        Verdict::SafeWithRisk => "SAFE WITH RISK",
        Verdict::Safe => "SAFE",
        _ => "UNKNOWN",
    }
}

/// Parse an optional `safe-migrate.toml` string in memory (never touching `std::fs`)
/// and validate it against the rule catalog.
pub fn parse_config(config_toml: Option<&str>, pg_version: Option<u32>) -> Result<Config, String> {
    let mut config = match config_toml {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed_table: toml::Table = toml::from_str(raw)
                .map_err(|error| format!("invalid safe-migrate.toml: {error}"))?;
            let has_explicit_stale_stats = parsed_table.contains_key("stale_stats_days");
            let mut parsed = toml::from_str::<Config>(raw)
                .map_err(|error| format!("invalid safe-migrate.toml: {error}"))?;
            // Keep embedded presets fresh unless the user explicitly sets stale_stats_days.
            if !has_explicit_stale_stats {
                parsed = parsed.with_stale_stats_days(36_500);
            }
            parsed
        }
        _ => Config::default().with_stale_stats_days(36_500),
    };

    // Match CLI `--assume-pg-version` precedence: explicit UI/flag selection overrides TOML.
    if let Some(version) = pg_version {
        let normalized = normalize_pg_version(version)?;
        config = config.with_assumed_postgres_version(normalized);
    }

    api::validate_config(&config).map_err(|error| error.to_string())?;
    Ok(config)
}

/// Return the crate version string.
pub fn version_str() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Serialize all available presets as JSON.
pub fn list_presets_json() -> String {
    serde_json::to_string(presets::PRESETS).expect("static preset metadata is always serializable")
}

/// Return the redacted [`api::BaselineInspection`] JSON for one preset.
pub fn inspect_preset_json(preset_id: &str) -> Result<String, String> {
    let baseline = presets::resolve_preset(preset_id)?;
    serde_json::to_string(&baseline.inspect())
        .map_err(|error| format!("failed to serialize baseline inspection: {error}"))
}

/// Run `safe-migrate` analysis on a JSON-encoded [`AnalyzeRequest`].
pub fn analyze_request_json(request_json: &str) -> Result<String, String> {
    let request: AnalyzeRequest = serde_json::from_str(request_json)
        .map_err(|error| format!("invalid analyze request JSON: {error}"))?;

    let config = parse_config(request.config_toml.as_deref(), request.pg_version)?;
    let baseline = presets::resolve_preset(&request.preset)?;
    let filename = if request.filename.trim().is_empty() {
        default_filename()
    } else {
        request.filename
    };

    let outcome = api::analyze(&config, filename, request.sql, baseline)
        .map_err(|error| error.to_string())?;

    let inspection = baseline.inspect();
    let effective_pg_version = match (
        inspection.postgresql_version_num,
        config.assumed_postgres_version(),
    ) {
        (Some(observed), Some(assumed)) if assumed < observed => Some(assumed),
        (Some(version), _) => Some(version),
        (None, Some(version)) => Some(version),
        (None, None) => None,
    };

    let response = AnalyzeResponse {
        report_json: outcome.json(),
        markdown: outcome.markdown(),
        should_halt: outcome.should_halt(),
        verdict: verdict_label(outcome.verdict()),
        recommendation: outcome.recommendation(),
        preset: request.preset,
        effective_pg_version,
    };

    serde_json::to_string(&response)
        .map_err(|error| format!("failed to serialize analysis response: {error}"))
}

/// Return the `safe-migrate-wasm` package version.
#[wasm_bindgen]
pub fn version() -> String {
    version_str().to_string()
}

/// Return JSON metadata for all embedded Playground presets.
#[wasm_bindgen]
pub fn list_presets() -> String {
    list_presets_json()
}

/// Inspect one embedded preset baseline and return JSON metadata.
#[wasm_bindgen]
pub fn inspect_preset(preset_id: &str) -> Result<String, JsValue> {
    inspect_preset_json(preset_id).map_err(|error| JsValue::from_str(&error))
}

/// Analyze SQL in-memory against an embedded preset and return JSON results.
#[wasm_bindgen]
pub fn analyze_sql(request_json: &str) -> Result<String, JsValue> {
    analyze_request_json(request_json).map_err(|error| JsValue::from_str(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn run_analyze(payload: Value) -> Value {
        let raw = analyze_request_json(&payload.to_string()).expect("analyze_request_json failed");
        serde_json::from_str(&raw).expect("response must be valid JSON")
    }

    #[test]
    fn all_presets_decode_and_inspect_cleanly() {
        let listed: Vec<Value> =
            serde_json::from_str(&list_presets_json()).expect("preset list must be valid JSON");
        assert_eq!(listed.len(), 8);

        for preset in presets::PRESETS {
            let inspection_raw =
                inspect_preset_json(preset.id).expect("preset inspection should succeed");
            let inspection: Value =
                serde_json::from_str(&inspection_raw).expect("inspection must be valid JSON");
            assert_eq!(
                inspection["available"].as_bool(),
                Some(preset.cache_available),
                "preset {} availability mismatch",
                preset.id
            );
            if preset.cache_available {
                assert_eq!(inspection["format_version"], 15);
            }
        }
    }

    #[test]
    fn hero_scenario_1_create_index_flips_across_row_stops_and_no_cache() {
        let sql = "SET lock_timeout = '5s';\nSET statement_timeout = '15min';\nCREATE INDEX orders_user_id_idx ON public.orders (user_id);";

        let small = run_analyze(json!({ "sql": sql, "preset": "demo_50", "pg_version": 16 }));
        assert_eq!(small["should_halt"], false);
        assert_eq!(small["verdict"], "SAFE");

        let medium = run_analyze(json!({ "sql": sql, "preset": "demo_50k", "pg_version": 16 }));
        assert_eq!(medium["should_halt"], false);
        assert_eq!(medium["verdict"], "CAUTIOUS");

        let large = run_analyze(json!({ "sql": sql, "preset": "demo_100k", "pg_version": 16 }));
        assert_eq!(large["should_halt"], true);
        assert_eq!(large["verdict"], "HALT");
        let violations = large["report_json"]["violations"]
            .as_array()
            .expect("violations array");
        assert!(
            violations
                .iter()
                .any(|v| v["rule_id"] == "require-concurrent-index"),
            "expected require-concurrent-index on demo_100k: {large}"
        );

        let huge = run_analyze(json!({ "sql": sql, "preset": "demo_10m", "pg_version": 16 }));
        assert_eq!(huge["should_halt"], true);
        assert_eq!(huge["verdict"], "HALT");

        let no_cache = run_analyze(json!({ "sql": sql, "preset": "none", "pg_version": 16 }));
        assert_eq!(no_cache["should_halt"], false);
        assert_eq!(no_cache["verdict"], "CAUTIOUS");
    }

    #[test]
    fn hero_scenario_2_unindexed_update_reacts_to_cached_indexes_and_rows() {
        let sql = "SET lock_timeout = '5s';\nSET statement_timeout = '15min';\nUPDATE public.orders SET status = 'archived' WHERE status = 'pending';";

        let small = run_analyze(json!({ "sql": sql, "preset": "demo_50", "pg_version": 16 }));
        assert_eq!(small["should_halt"], false);

        let large = run_analyze(json!({ "sql": sql, "preset": "demo_1m", "pg_version": 16 }));
        assert_eq!(large["should_halt"], true);
        assert_eq!(large["verdict"], "HALT");

        let no_cache = run_analyze(json!({ "sql": sql, "preset": "none", "pg_version": 16 }));
        assert_eq!(no_cache["should_halt"], false);
    }

    #[test]
    fn hero_scenario_3_alter_table_missing_lock_timeout_and_rewrite() {
        let sql = "ALTER TABLE public.orders ALTER COLUMN total_cents TYPE bigint;";

        let large = run_analyze(json!({ "sql": sql, "preset": "demo_10m", "pg_version": 16 }));
        assert_eq!(large["should_halt"], true);
        assert_eq!(large["verdict"], "HALT");
        let violations = large["report_json"]["violations"]
            .as_array()
            .expect("violations array");
        assert!(
            violations
                .iter()
                .any(|v| v["rule_id"] == "require-lock-timeout"),
            "expected require-lock-timeout: {large}"
        );

        let no_cache = run_analyze(json!({ "sql": sql, "preset": "none", "pg_version": 16 }));
        assert!(
            !no_cache["report_json"]["not_evaluated"]
                .as_array()
                .expect("not_evaluated array")
                .is_empty(),
            "expected not_evaluated checks in --no-cache mode"
        );
    }

    #[test]
    fn rules_catalog_preset_reproduces_live_tests_rule_57_halt() {
        let sql = "\
            CREATE TABLE public.invalid_idx_parent (id integer) PARTITION BY LIST (id);\n\
            CREATE TABLE public.invalid_idx_part PARTITION OF public.invalid_idx_parent FOR VALUES IN (1);\n\
            CREATE INDEX idx_invalid_parent_id ON ONLY public.invalid_idx_parent (id);\n\
            CREATE INDEX IF NOT EXISTS idx_invalid_parent_id ON public.invalid_idx_parent (id);";

        let res = run_analyze(json!({ "sql": sql, "preset": "rules_catalog" }));
        assert_eq!(res["should_halt"], true);
        assert_eq!(res["verdict"], "HALT");
        let violations = res["report_json"]["violations"]
            .as_array()
            .expect("violations array");
        assert!(
            violations
                .iter()
                .any(|v| v["rule_id"] == "invalid-index-if-not-exists"),
            "expected invalid-index-if-not-exists finding: {res}"
        );
    }

    #[test]
    fn config_toml_parses_in_memory_and_rejects_invalid_inputs() {
        let sql = "SET lock_timeout = '5s';\nSET statement_timeout = '15min';\nCREATE INDEX orders_user_id_idx ON public.orders (user_id);";
        let res = run_analyze(json!({
            "sql": sql,
            "preset": "demo_10m",
            "pg_version": 16,
            "config_toml": "stale_stats_days = 36500\n[rules.require-concurrent-index]\ndisabled = true\n"
        }));
        assert_eq!(res["should_halt"], false);
        assert_eq!(res["verdict"], "SAFE");

        let bad_toml = analyze_request_json(
            &json!({ "sql": sql, "preset": "demo_10m", "config_toml": "not valid toml = [" })
                .to_string(),
        )
        .expect_err("invalid TOML must return an error");
        assert!(bad_toml.contains("invalid safe-migrate.toml"));

        let bad_rule = analyze_request_json(
            &json!({
                "sql": sql,
                "preset": "demo_10m",
                "config_toml": "[rules.does-not-exist]\ndisabled = true\n"
            })
            .to_string(),
        )
        .expect_err("unknown rule ID must fail config validation");
        assert!(bad_rule.contains("does-not-exist"));

        let bad_pg = analyze_request_json(
            &json!({ "sql": sql, "preset": "none", "pg_version": 13 }).to_string(),
        )
        .expect_err("unsupported PG version must return an error");
        assert!(bad_pg.contains("unsupported pg_version"));
    }

    #[test]
    fn effective_pg_version_matches_conservative_analyzer_floor() {
        let sql = "SELECT 1;";
        let older_floor = run_analyze(json!({
            "sql": sql,
            "preset": "rules_catalog",
            "pg_version": 14
        }));
        assert_eq!(older_floor["effective_pg_version"], 140_000);

        let newer_assumed = run_analyze(json!({
            "sql": sql,
            "preset": "rules_catalog",
            "pg_version": 17
        }));
        assert_eq!(newer_assumed["effective_pg_version"], 160_016);

        let no_cache_assumed = run_analyze(json!({
            "sql": sql,
            "preset": "none",
            "pg_version": 17
        }));
        assert_eq!(no_cache_assumed["effective_pg_version"], 170_000);
    }

    #[test]
    fn config_toml_preserves_stale_stats_and_explicit_pg_version() {
        let cfg_without_stale = parse_config(
            Some("[rules.require-concurrent-index]\ndisabled = true\n"),
            Some(18),
        )
        .expect("config should parse");
        assert_eq!(cfg_without_stale.stale_stats_days(), 36_500);
        assert_eq!(cfg_without_stale.assumed_postgres_version(), Some(180_000));

        let cfg_with_explicit = parse_config(
            Some("stale_stats_days = 14\nassume_pg_version = 150000\n"),
            None,
        )
        .expect("explicit config should parse");
        assert_eq!(cfg_with_explicit.stale_stats_days(), 14);
        assert_eq!(cfg_with_explicit.assumed_postgres_version(), Some(150_000));

        let cfg_cli_override = parse_config(
            Some("stale_stats_days = 14\nassume_pg_version = 150000\n"),
            Some(18),
        )
        .expect("override config should parse");
        assert_eq!(cfg_cli_override.stale_stats_days(), 14);
        assert_eq!(cfg_cli_override.assumed_postgres_version(), Some(180_000));
    }

    #[test]
    fn analyze_request_handles_malformed_json_unknown_preset_and_empty_filename() {
        let bad_json = analyze_request_json("{not valid json");
        assert!(bad_json.is_err());

        let unknown_preset = analyze_request_json(
            &json!({
                "sql": "SELECT 1;",
                "preset": "nonexistent_preset"
            })
            .to_string(),
        );
        assert!(unknown_preset.is_err());

        let empty_filename = run_analyze(json!({
            "sql": "ALTER TABLE orders ADD COLUMN note text;",
            "filename": "   ",
            "preset": "none"
        }));
        assert!(
            empty_filename["markdown"]
                .as_str()
                .unwrap_or("")
                .contains("migration.sql")
        );
    }
}
