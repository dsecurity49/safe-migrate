//! Public configuration model (`Config`, `FrameworkPreset`, `RuleConfig`) and `safe-migrate.toml` loader.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::Error;

/// Migration framework preset controlling default execution assumptions
/// (such as whether each migration file runs inside an implicit transaction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum FrameworkPreset {
    /// Prisma Migrate (multi-statement PostgreSQL migrations execute in an implicit transaction block).
    Prisma,
    /// Drizzle ORM / Drizzle Kit (wraps PostgreSQL migrations in a transaction by default).
    Drizzle,
    /// Flyway (`executeInTransaction = true` by default on PostgreSQL).
    Flyway,
    /// Liquibase (`runInTransaction = true` by default on PostgreSQL).
    Liquibase,
    /// Diesel (`run_in_transaction = true` by default).
    Diesel,
    /// SQLx (`sqlx migrate` runs each migration in a transaction by default).
    Sqlx,
    /// Pressly Goose (runs each migration in a transaction by default).
    Goose,
    /// Alembic (uses transactional DDL by default on PostgreSQL).
    Alembic,
    /// Ruby on Rails ActiveRecord (wraps migrations in a transaction by default).
    Rails,
    /// Supabase CLI (runs each migration file in its own transaction by default).
    Supabase,
    /// golang-migrate (does not wrap migrations in an explicit transaction by default).
    GolangMigrate,
}

impl FrameworkPreset {
    /// Every supported framework preset in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Prisma,
        Self::Drizzle,
        Self::Flyway,
        Self::Liquibase,
        Self::Diesel,
        Self::Sqlx,
        Self::Goose,
        Self::Alembic,
        Self::Rails,
        Self::Supabase,
        Self::GolangMigrate,
    ];

    /// Return the canonical kebab-case preset identifier used in TOML and CLI flags.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prisma => "prisma",
            Self::Drizzle => "drizzle",
            Self::Flyway => "flyway",
            Self::Liquibase => "liquibase",
            Self::Diesel => "diesel",
            Self::Sqlx => "sqlx",
            Self::Goose => "goose",
            Self::Alembic => "alembic",
            Self::Rails => "rails",
            Self::Supabase => "supabase",
            Self::GolangMigrate => "golang-migrate",
        }
    }

    /// Return whether this framework runs migration files inside an implicit
    /// transaction block by default on PostgreSQL.
    ///
    /// This is a configuration default; the engine applies script-sensitive
    /// exceptions when `assume_in_transaction` is not explicitly overridden
    /// (for example, Prisma single-statement scripts and Flyway scripts
    /// containing only non-transactional statements run outside a transaction).
    pub fn assumes_in_transaction(self) -> bool {
        match self {
            Self::Prisma
            | Self::Drizzle
            | Self::Flyway
            | Self::Liquibase
            | Self::Diesel
            | Self::Sqlx
            | Self::Goose
            | Self::Alembic
            | Self::Rails
            | Self::Supabase => true,
            Self::GolangMigrate => false,
        }
    }
}

impl std::fmt::Display for FrameworkPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for FrameworkPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "prisma" => Ok(Self::Prisma),
            "drizzle" => Ok(Self::Drizzle),
            "flyway" => Ok(Self::Flyway),
            "liquibase" => Ok(Self::Liquibase),
            "diesel" => Ok(Self::Diesel),
            "sqlx" => Ok(Self::Sqlx),
            "goose" => Ok(Self::Goose),
            "alembic" => Ok(Self::Alembic),
            "rails" => Ok(Self::Rails),
            "supabase" => Ok(Self::Supabase),
            "golang-migrate" => Ok(Self::GolangMigrate),
            _ => Err(format!(
                "unknown framework preset '{s}'; valid presets: {}",
                Self::ALL
                    .iter()
                    .map(|preset| preset.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

/// Per-rule configuration accepted by `safe-migrate.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub(crate) disabled: Option<bool>,
    pub(crate) tier1_threshold_rows: Option<u64>,
    pub(crate) tier2_threshold_rows: Option<u64>,
}

impl RuleConfig {
    /// Start an empty per-rule override.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable this rule without changing its thresholds.
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = Some(disabled);
        self
    }

    /// Override the row thresholds supported by this rule.
    pub fn tier_thresholds(mut self, tier1_rows: Option<u64>, tier2_rows: Option<u64>) -> Self {
        self.tier1_threshold_rows = tier1_rows;
        self.tier2_threshold_rows = tier2_rows;
        self
    }

    /// Return the explicit enabled/disabled override, if one was configured.
    pub fn disabled_override(&self) -> Option<bool> {
        self.disabled
    }

    /// Return the explicit Tier 1 row threshold, if one was configured.
    pub fn tier1_threshold_rows(&self) -> Option<u64> {
        self.tier1_threshold_rows
    }

    /// Return the explicit Tier 2 row threshold, if one was configured.
    pub fn tier2_threshold_rows(&self) -> Option<u64> {
        self.tier2_threshold_rows
    }
}

/// Complete safe-migrate configuration.
///
/// This type is defined by the supported API. Internal engine modules consume
/// it, so configuration behavior does not depend on an implementation type
/// leaking through a re-export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub(crate) tier1_threshold_rows: u64,
    pub(crate) tier2_threshold_rows: u64,
    pub(crate) stale_stats_days: u64,
    pub(crate) toast_width_threshold_bytes: i32,
    pub(crate) default_rows: u64,
    pub(crate) auto_sync: bool,
    pub(crate) cache_encryption: bool,
    pub(crate) allow_inline_suppressions: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) framework: Option<FrameworkPreset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) assume_in_transaction: Option<bool>,
    pub(crate) strict_lock_timeout: bool,
    pub(crate) rules: BTreeMap<String, RuleConfig>,
    pub(crate) assume_pg_version: Option<u32>,
    /// The database the migrations are applied to. Analysis runs offline, so
    /// this is the only place the target's identity can come from; PostgreSQL
    /// checks a `REINDEX DATABASE`/`REINDEX SYSTEM` name against the database
    /// the session is connected to, and never against a baseline's source.
    pub(crate) target_database: Option<String>,
    pub(crate) disabled_rules: BTreeSet<String>,
    pub(crate) schemas: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tier1_threshold_rows: 100_000,
            tier2_threshold_rows: 10_000,
            stale_stats_days: 7,
            toast_width_threshold_bytes: 2048,
            default_rows: 10_000,
            auto_sync: false,
            cache_encryption: false,
            allow_inline_suppressions: false,
            framework: None,
            assume_in_transaction: None,
            strict_lock_timeout: false,
            assume_pg_version: None,
            target_database: None,
            disabled_rules: BTreeSet::new(),
            rules: BTreeMap::new(),
            schemas: None,
        }
    }
}

impl Config {
    /// Validate rule IDs, per-rule settings, thresholds, and schema scope.
    ///
    /// # Errors
    ///
    /// Returns a configuration error describing every invalid rule ID or the
    /// first invalid setting.
    pub fn validate(&self) -> Result<(), Error> {
        super::validate_config(self)
    }

    /// Return whether baseline caches are expected to be encrypted.
    pub fn cache_encryption(&self) -> bool {
        self.cache_encryption
    }

    /// Return whether a CLI caller may refresh stale baselines automatically.
    pub fn auto_sync(&self) -> bool {
        self.auto_sync
    }

    /// Return the maximum accepted age of catalog statistics, in days.
    pub fn stale_stats_days(&self) -> u64 {
        self.stale_stats_days
    }

    /// Return the default Tier 1 row threshold.
    pub fn tier1_threshold_rows(&self) -> u64 {
        self.tier1_threshold_rows
    }

    /// Return the default Tier 2 row threshold.
    pub fn tier2_threshold_rows(&self) -> u64 {
        self.tier2_threshold_rows
    }

    /// Return the conservative row estimate used when statistics are absent.
    pub fn default_rows(&self) -> u64 {
        self.default_rows
    }

    /// Return the TOAST-width threshold used by rewrite analysis.
    pub fn toast_width_threshold_bytes(&self) -> i32 {
        self.toast_width_threshold_bytes
    }

    /// Return the PostgreSQL version assumed when no connected baseline provides
    /// one, or `None` when the version is simply unknown.
    pub fn assumed_postgres_version(&self) -> Option<u32> {
        self.assume_pg_version
    }

    /// The database the migrations are applied to, when the caller states it.
    pub fn target_database(&self) -> Option<&str> {
        self.target_database.as_deref()
    }

    /// Return the configured schema scope, or `None` for all non-system schemas.
    pub fn schema_scope(&self) -> Option<&[String]> {
        self.schemas.as_deref()
    }

    /// Set whether baseline caches are encrypted.
    pub fn with_cache_encryption(mut self, enabled: bool) -> Self {
        self.cache_encryption = enabled;
        self
    }

    /// Set whether a CLI caller may refresh stale baselines automatically.
    pub fn with_auto_sync(mut self, enabled: bool) -> Self {
        self.auto_sync = enabled;
        self
    }

    /// Set the maximum accepted age of catalog statistics, in days.
    pub fn with_stale_stats_days(mut self, days: u64) -> Self {
        self.stale_stats_days = days;
        self
    }

    /// Set the default row thresholds for Tier 1 and Tier 2 findings.
    pub fn with_tier_thresholds(mut self, tier1_rows: u64, tier2_rows: u64) -> Self {
        self.tier1_threshold_rows = tier1_rows;
        self.tier2_threshold_rows = tier2_rows;
        self
    }

    /// Set the conservative row estimate used when statistics are absent.
    pub fn with_default_rows(mut self, rows: u64) -> Self {
        self.default_rows = rows;
        self
    }

    /// Set the TOAST-width threshold used by rewrite analysis.
    pub fn with_toast_width_threshold_bytes(mut self, bytes: i32) -> Self {
        self.toast_width_threshold_bytes = bytes;
        self
    }

    /// Set the PostgreSQL version assumed when no connected baseline provides one.
    ///
    /// Use a PostgreSQL 14–19 server version number only when the deployment
    /// target is known. [`Config::validate`] rejects unsupported values.
    pub fn with_assumed_postgres_version(mut self, version_num: u32) -> Self {
        self.assume_pg_version = Some(version_num);
        self
    }

    /// Set the database the migrations are applied to.
    ///
    /// A `REINDEX DATABASE` or `REINDEX SYSTEM` that names a database is
    /// checked against this name, because analysis runs without a session.
    #[must_use]
    pub fn with_target_database(mut self, database: impl Into<String>) -> Self {
        self.target_database = Some(database.into());
        self
    }

    /// Restrict synchronization and analysis to the supplied non-empty schema names.
    pub fn with_schema_scope(
        mut self,
        schemas: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.schemas = Some(schemas.into_iter().map(Into::into).collect());
        self
    }

    /// Synchronize all visible non-system schemas.
    pub fn with_all_non_system_schemas(mut self) -> Self {
        self.schemas = None;
        self
    }

    /// Return whether inline `-- safe-migrate: ignore(...)` directives in SQL
    /// files are honoured.
    ///
    /// When `false` (the default), inline suppressions are rejected and produce
    /// a Tier 1 `inline-suppression-disabled` finding. Suppressions must be
    /// declared explicitly in `safe-migrate.toml` so that they appear in pull
    /// request diffs and are subject to code review.
    pub fn allow_inline_suppressions(&self) -> bool {
        self.allow_inline_suppressions
    }

    /// Allow or disallow inline `-- safe-migrate: ignore(...)` directives.
    ///
    /// Set to `true` only when per-migration inline suppressions are part of
    /// your review workflow. The recommended default is `false`.
    pub fn with_allow_inline_suppressions(mut self, allow: bool) -> Self {
        self.allow_inline_suppressions = allow;
        self
    }

    /// Return the configured migration framework preset, if any.
    pub fn framework(&self) -> Option<FrameworkPreset> {
        self.framework
    }

    /// Configure a migration framework preset for default execution assumptions.
    ///
    /// Explicit `assume_in_transaction` settings (from TOML, CLI flags, or
    /// [`Self::with_assume_in_transaction`]) always take precedence over the
    /// framework preset default.
    pub fn with_framework(mut self, framework: FrameworkPreset) -> Self {
        self.framework = Some(framework);
        self
    }

    /// Clear any configured migration framework preset.
    pub fn without_framework(mut self) -> Self {
        self.framework = None;
        self
    }

    /// Return the configured default for whether migration files execute inside
    /// an implicit transaction block (for runners like Prisma, Drizzle, Flyway,
    /// Liquibase, Goose, Diesel, SQLx, Alembic, Supabase, or ActiveRecord).
    ///
    /// Explicit `assume_in_transaction` settings override the configured
    /// [`FrameworkPreset`]. When inferred from a preset without an explicit
    /// override, the engine may still skip the implicit transaction for
    /// script-sensitive cases such as Prisma single-statement scripts or Flyway
    /// scripts containing only non-transactional statements.
    pub fn assume_in_transaction(&self) -> bool {
        self.assume_in_transaction
            .or_else(|| self.framework.map(FrameworkPreset::assumes_in_transaction))
            .unwrap_or(false)
    }

    pub(crate) fn explicit_assume_in_transaction(&self) -> Option<bool> {
        self.assume_in_transaction
    }

    /// Explicitly set whether each migration file runs inside an implicit
    /// transaction block, overriding any [`FrameworkPreset`] default.
    pub fn with_assume_in_transaction(mut self, enabled: bool) -> Self {
        self.assume_in_transaction = Some(enabled);
        self
    }

    /// Return whether missing or ineffective `lock_timeout` on `ACCESS EXCLUSIVE`
    /// DDL escalates `require-lock-timeout` from Tier 2 to Tier 1 (blocking).
    pub fn strict_lock_timeout(&self) -> bool {
        self.strict_lock_timeout
    }

    /// Opt in to escalating `require-lock-timeout` to Tier 1 (blocking) when a
    /// statement acquires an `ACCESS EXCLUSIVE` lock without an effective
    /// `lock_timeout`.
    pub fn with_strict_lock_timeout(mut self, enabled: bool) -> Self {
        self.strict_lock_timeout = enabled;
        self
    }

    /// Add or replace a per-rule configuration override.
    pub fn with_rule(mut self, rule_id: impl Into<String>, rule: RuleConfig) -> Self {
        self.rules.insert(rule_id.into(), rule);
        self
    }

    /// Return an explicit per-rule override, if configured.
    pub fn rule_config(&self, rule_id: &str) -> Option<&RuleConfig> {
        self.rules.get(rule_id)
    }

    /// Disable one primary rule by ID.
    pub fn disable_rule(mut self, rule_id: impl Into<String>) -> Self {
        let rule_id = rule_id.into();
        self.disabled_rules.remove(&rule_id);
        self.rules.entry(rule_id).or_default().disabled = Some(true);
        self
    }

    /// Enable one primary rule by ID while preserving its threshold overrides.
    pub fn enable_rule(mut self, rule_id: impl Into<String>) -> Self {
        let rule_id = rule_id.into();
        self.disabled_rules.remove(&rule_id);
        self.rules.entry(rule_id).or_default().disabled = Some(false);
        self
    }

    /// Load a TOML configuration, returning defaults when the file is absent.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when an existing file cannot be read,
    /// parsed, or validated.
    pub fn load_from_file(path: &Path) -> Result<Self, Error> {
        match fs::read_to_string(path) {
            Ok(contents) => Self::parse_file(path, &contents),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(Error::with_source(
                super::ErrorKind::Configuration,
                format!("failed to read {}", path.display()),
                error,
            )),
        }
    }

    /// Load a TOML configuration and fail when the file is absent.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when the file cannot be read, parsed, or
    /// validated.
    pub fn load_required_from_file(path: &Path) -> Result<Self, Error> {
        let contents = fs::read_to_string(path).map_err(|error| {
            Error::with_source(
                super::ErrorKind::Configuration,
                format!("failed to read {}", path.display()),
                error,
            )
        })?;
        Self::parse_file(path, &contents)
    }

    fn parse_file(path: &Path, contents: &str) -> Result<Self, Error> {
        let config: Self = toml::from_str(contents).map_err(|error| {
            Error::with_source(
                super::ErrorKind::Configuration,
                format!("failed to parse {}", path.display()),
                error,
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Return whether a rule is disabled under this configuration, including
    /// opt-in rules that have not been explicitly enabled.
    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        // Either form disables the rule; an explicit `enabled` cannot re-enable
        // something the legacy list still names.
        if self.disabled_rules.contains(rule_id) {
            return true;
        }

        if let Some(disabled) = self.rules.get(rule_id).and_then(|rule| rule.disabled) {
            return disabled;
        }

        crate::_internal::rules::registry::find_primary_rule(rule_id)
            .is_some_and(|descriptor| !descriptor.default_enabled)
    }

    /// Return a rule's effective Tier 1 threshold.
    pub fn rule_tier1_threshold(&self, rule_id: &str) -> u64 {
        self.rules
            .get(rule_id)
            .and_then(|rule| rule.tier1_threshold_rows)
            .unwrap_or(self.tier1_threshold_rows)
    }

    /// Return a rule's effective Tier 2 threshold.
    pub fn rule_tier2_threshold(&self, rule_id: &str) -> u64 {
        self.rules
            .get(rule_id)
            .and_then(|rule| rule.tier2_threshold_rows)
            .unwrap_or(self.tier2_threshold_rows)
    }

    /// Resolve a direct sync's schema scope. Explicit command input wins over
    /// the shared configuration.
    pub(crate) fn sync_schemas<'a>(
        &'a self,
        command_schemas: Option<&'a [String]>,
    ) -> Result<Option<&'a [String]>, Error> {
        let schemas = command_schemas.or(self.schemas.as_deref());
        if schemas.is_some_and(|schemas| {
            schemas.is_empty() || schemas.iter().any(|schema| schema.trim().is_empty())
        }) {
            return Err(Error::configuration(
                "schemas must not be empty and no schema name may be blank",
            ));
        }
        Ok(schemas)
    }

    pub(crate) fn validate_rule_ids<'a>(
        &self,
        primary_rule_ids: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), Error> {
        let valid: BTreeSet<&'a str> = primary_rule_ids.into_iter().collect();
        let unknown: BTreeSet<&str> = self
            .rules
            .keys()
            .map(String::as_str)
            .chain(self.disabled_rules.iter().map(String::as_str))
            .filter(|rule_id| !valid.contains(rule_id))
            .collect();

        if unknown.is_empty() {
            return Ok(());
        }

        Err(Error::configuration(format!(
            "Unknown primary rule ID(s): {}. Valid primary rule IDs: {}",
            unknown.into_iter().collect::<Vec<_>>().join(", "),
            valid.into_iter().collect::<Vec<_>>().join(", ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn granular_rule_configuration_is_loaded() {
        let mut file = NamedTempFile::new().expect("create temporary config");
        writeln!(
            file,
            r#"
            tier1_threshold_rows = 500000

            [rules.blocking-constraint]
            tier1_threshold_rows = 50000

            [rules.missing-idempotency]
            disabled = true
        "#
        )
        .expect("write temporary config");

        let config = Config::load_from_file(file.path()).expect("load valid config");
        assert_eq!(config.tier1_threshold_rows, 500_000);
        assert_eq!(config.rule_tier1_threshold("blocking-constraint"), 50_000);
        assert_eq!(config.rule_tier1_threshold("unspecified-rule"), 500_000);
        assert!(!config.auto_sync);
        assert!(!config.cache_encryption);
        assert!(config.is_rule_disabled("missing-idempotency"));
        assert!(!config.is_rule_disabled("blocking-constraint"));
    }

    #[test]
    fn legacy_disabled_rules_load_and_disable() {
        let config: Config =
            toml::from_str(r#"disabled_rules = ["missing-idempotency", "blocking-constraint"]"#)
                .expect("legacy disabled_rules list must load");
        assert!(config.is_rule_disabled("missing-idempotency"));
        assert!(config.is_rule_disabled("blocking-constraint"));
        assert!(!config.is_rule_disabled("other-rule"));
    }

    #[test]
    fn command_schema_filter_takes_precedence() {
        let config = Config {
            schemas: Some(vec!["public".to_owned()]),
            ..Config::default()
        };
        let command_schemas = vec!["auth".to_owned()];

        assert_eq!(
            config.sync_schemas(None).unwrap(),
            Some(["public".to_owned()].as_slice())
        );
        assert_eq!(
            config.sync_schemas(Some(&command_schemas)).unwrap(),
            Some(["auth".to_owned()].as_slice())
        );
    }

    #[test]
    fn empty_schema_scope_is_rejected() {
        let config = Config::default();
        assert!(config.sync_schemas(Some(&[])).is_err());
        assert!(config.sync_schemas(Some(&[String::new()])).is_err());
    }

    #[test]
    fn optional_and_required_missing_config_have_distinct_behavior() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.toml");

        assert_eq!(
            Config::load_from_file(&missing)
                .unwrap()
                .tier1_threshold_rows,
            Config::default().tier1_threshold_rows
        );
        assert!(Config::load_required_from_file(&missing).is_err());
    }

    #[test]
    fn unknown_rule_ids_are_reported_together() {
        let mut config = Config::default();
        config
            .rules
            .insert("typo-rule".to_owned(), RuleConfig::default());
        config.disabled_rules = ["known-rule".to_owned(), "other-typo".to_owned()]
            .into_iter()
            .collect();

        let error = config
            .validate_rule_ids(["known-rule"])
            .expect_err("unknown rule IDs must fail validation")
            .to_string();
        assert!(error.contains("other-typo, typo-rule"));
        assert!(error.contains("Valid primary rule IDs: known-rule"));
    }

    #[test]
    fn known_rule_ids_are_accepted() {
        let mut config = Config::default();
        config
            .rules
            .insert("known-rule".to_owned(), RuleConfig::default());
        config.disabled_rules = ["known-rule".to_owned()].into_iter().collect();
        config.validate_rule_ids(["known-rule"]).unwrap();
    }

    #[test]
    fn unknown_configuration_fields_are_rejected() {
        let top_level = toml::from_str::<Config>("auto_syn = true")
            .expect_err("unknown top-level settings must fail")
            .to_string();
        assert!(top_level.contains("unknown field `auto_syn`"));
        assert!(top_level.contains("auto_sync"));

        let per_rule =
            toml::from_str::<Config>("[rules.blocking-constraint]\ntier1_threshold_row = 1")
                .expect_err("unknown per-rule settings must fail")
                .to_string();
        assert!(per_rule.contains("unknown field `tier1_threshold_row`"));
        assert!(per_rule.contains("tier1_threshold_rows"));
    }

    #[test]
    fn framework_presets_infer_transaction_defaults_and_honor_explicit_override() {
        for preset in FrameworkPreset::ALL {
            let parsed: FrameworkPreset = preset.as_str().parse().expect("round-trip preset name");
            assert_eq!(parsed, *preset);
            assert_eq!(preset.to_string(), preset.as_str());

            let cfg: Config = toml::from_str(&format!(r#"framework = "{}""#, preset.as_str()))
                .expect("framework preset must deserialize from TOML");
            assert_eq!(cfg.framework(), Some(*preset));
            assert_eq!(cfg.assume_in_transaction(), preset.assumes_in_transaction());
        }

        assert!(FrameworkPreset::Prisma.assumes_in_transaction());
        assert!(FrameworkPreset::Drizzle.assumes_in_transaction());
        assert!(FrameworkPreset::Flyway.assumes_in_transaction());
        assert!(FrameworkPreset::Liquibase.assumes_in_transaction());
        assert!(FrameworkPreset::Diesel.assumes_in_transaction());
        assert!(FrameworkPreset::Sqlx.assumes_in_transaction());
        assert!(FrameworkPreset::Goose.assumes_in_transaction());
        assert!(FrameworkPreset::Alembic.assumes_in_transaction());
        assert!(FrameworkPreset::Rails.assumes_in_transaction());
        assert!(FrameworkPreset::Supabase.assumes_in_transaction());
        assert!(!FrameworkPreset::GolangMigrate.assumes_in_transaction());

        // Explicit assume_in_transaction in TOML overrides the framework preset.
        let prisma_no_tx: Config = toml::from_str(
            r#"
            framework = "prisma"
            assume_in_transaction = false
            "#,
        )
        .expect("explicit false overrides prisma preset");
        assert_eq!(prisma_no_tx.framework(), Some(FrameworkPreset::Prisma));
        assert!(!prisma_no_tx.assume_in_transaction());

        let golang_with_tx: Config = toml::from_str(
            r#"
            framework = "golang-migrate"
            assume_in_transaction = true
            "#,
        )
        .expect("explicit true overrides golang-migrate preset");
        assert_eq!(
            golang_with_tx.framework(),
            Some(FrameworkPreset::GolangMigrate)
        );
        assert!(golang_with_tx.assume_in_transaction());

        // Builder precedence matches TOML precedence regardless of call order.
        let overridden_builder = Config::default()
            .with_assume_in_transaction(false)
            .with_framework(FrameworkPreset::Flyway);
        assert!(!overridden_builder.assume_in_transaction());

        let cleared = Config::default()
            .with_framework(FrameworkPreset::Drizzle)
            .without_framework();
        assert_eq!(cleared.framework(), None);
        assert!(!cleared.assume_in_transaction());
    }

    #[test]
    fn unknown_framework_preset_is_rejected() {
        let toml_err = toml::from_str::<Config>(r#"framework = "unknown-runner""#)
            .expect_err("unknown framework preset must fail TOML parsing")
            .to_string();
        assert!(toml_err.contains("unknown variant `unknown-runner`"));

        let str_err = "unknown-runner"
            .parse::<FrameworkPreset>()
            .expect_err("unknown framework preset must fail FromStr");
        assert!(str_err.contains("unknown framework preset 'unknown-runner'"));
        assert!(str_err.contains("prisma"));
        assert!(str_err.contains("golang-migrate"));
    }

    #[test]
    fn strict_lock_timeout_defaults_false_and_loads_from_toml() {
        assert!(!Config::default().strict_lock_timeout());
        let cfg: Config = toml::from_str("strict_lock_timeout = true")
            .expect("strict_lock_timeout must deserialize from TOML");
        assert!(cfg.strict_lock_timeout());
        assert!(!cfg.with_strict_lock_timeout(false).strict_lock_timeout());
    }

    #[test]
    fn is_rule_disabled_reflects_opt_in_default_and_explicit_enable() {
        let default_config = Config::default();
        assert!(default_config.is_rule_disabled("require-primary-key"));
        assert!(!default_config.is_rule_disabled("blocking-constraint"));

        let enabled = default_config
            .clone()
            .with_rule("require-primary-key", RuleConfig::new().disabled(false));
        assert!(!enabled.is_rule_disabled("require-primary-key"));
    }
}
