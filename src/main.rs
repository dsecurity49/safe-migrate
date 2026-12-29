//! CLI entry point (`safe-migrate`) implementing `init`, `lint`, `lint-chain`, `sync`, `cache inspect`, and `rules` commands.

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use safe_migrate::api::{
    self, AnalysisOutcome, AutoSyncStatus, Baseline, BaselineInspection, Config, FrameworkPreset,
    Migration, Rule,
};
use std::fs;
use std::path::{Path, PathBuf};

const EXIT_BLOCKING_FINDINGS: i32 = 2;

/// Schema version of the `rules --json` catalogue, which is versioned
/// independently of the lint report. Version 3 renamed `remediation` to
/// `recipe`; consumers must branch on it before reading a descriptor.
const RULES_JSON_SCHEMA_VERSION: u32 = 3;

fn terminal_inline(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            output.extend(character.escape_default());
        } else {
            output.push(character);
        }
    }
    output
}

pub(crate) fn write_report_file_atomically(
    dir: &Path,
    dest: &Path,
    contents: &[u8],
    label: &str,
) -> Result<()> {
    if dest
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(anyhow::anyhow!(
            "Refusing to write {label} to symlink destination: {}",
            dest.display()
        ));
    }
    let mut temp = tempfile::NamedTempFile::new_in(dir).with_context(|| {
        format!(
            "Failed to create temporary file for {label} in {}",
            dir.display()
        )
    })?;
    std::io::Write::write_all(&mut temp, contents)
        .with_context(|| format!("Failed to write {label}: {}", dest.display()))?;
    temp.persist(dest)
        .map_err(|err| err.error)
        .with_context(|| format!("Failed to persist {label}: {}", dest.display()))?;
    Ok(())
}

pub(crate) fn display_path(path: &Path) -> String {
    terminal_inline(&path.display().to_string())
}

mod cli_init;
mod cli_layout;
use cli_init::InitCommands;
use cli_layout::MigrationLayout;

#[derive(Parser, Debug)]
#[command(name = "safe-migrate")]
#[command(version)]
#[command(
    about = "Check PostgreSQL migrations against a synchronized database baseline",
    long_about = None
)]
struct Cli {
    /// Disable colored output
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create reviewed project integration files
    Init {
        #[command(subcommand)]
        command: InitCommands,
    },
    /// Lint a SQL migration file
    Lint {
        #[arg(short, long)]
        file: PathBuf,

        /// Read configuration from this file; otherwise use safe-migrate.toml when present
        #[arg(long)]
        config: Option<PathBuf>,

        #[arg(long, default_value = ".safe-migrate.cache")]
        cache: PathBuf,

        /// Bypass the local cache file and evaluate with conservative assumptions (skips cache-dependent checks)
        #[arg(long)]
        no_cache: bool,

        /// Require encrypted cache reading (overrides cache_encryption = false in TOML)
        #[arg(long, conflicts_with = "no_cache")]
        encrypted_cache: bool,

        /// Skip automatic synchronization configured in TOML for this run
        #[arg(long)]
        no_auto_sync: bool,

        /// Migration framework preset for default transaction assumptions (e.g. prisma, drizzle, flyway, diesel, sqlx, goose, alembic, rails, liquibase, supabase, golang-migrate)
        #[arg(long)]
        framework: Option<FrameworkPreset>,

        /// Assume the migration executes inside an implicit transaction block
        #[arg(long, conflicts_with = "no_assume_in_transaction")]
        assume_in_transaction: bool,

        /// Disable implicit transaction block assumption (overrides framework preset and assume_in_transaction = true in TOML)
        #[arg(long, conflicts_with = "assume_in_transaction")]
        no_assume_in_transaction: bool,

        /// Escalate missing lock_timeout on ACCESS EXCLUSIVE DDL to Tier 1 (blocking)
        #[arg(long, conflicts_with = "no_strict_lock_timeout")]
        strict_lock_timeout: bool,

        /// Disable strict lock_timeout escalation (overrides strict_lock_timeout = true in TOML)
        #[arg(long, conflicts_with = "strict_lock_timeout")]
        no_strict_lock_timeout: bool,

        /// Assume a specific PostgreSQL version number (140000-199999 for PG 14-19; e.g. 160000 for PG 16)
        #[arg(long)]
        assume_pg_version: Option<u32>,

        /// Target database name for database-qualified operations such as REINDEX DATABASE
        #[arg(long)]
        target_database: Option<String>,

        /// Output results in JSON format for CI/CD integration
        #[arg(long, conflicts_with_all = ["interactive", "markdown"])]
        json: bool,

        /// Output a deterministic Markdown report for pull-request artifacts
        #[arg(long, conflicts_with_all = ["interactive", "json"])]
        markdown: bool,

        /// Launch an interactive terminal UI to browse violations
        #[arg(short, long, conflicts_with_all = ["json", "markdown"])]
        interactive: bool,

        /// Write JSON and Markdown reports to this directory in one analysis pass
        #[arg(long, conflicts_with_all = ["interactive", "json", "markdown"])]
        report_dir: Option<PathBuf>,
    },
    /// Lint a chain of SQL migration files in order (state persists across files)
    #[command(group(
        clap::ArgGroup::new("chain_input")
            .required(true)
            .args(["dir", "files", "file_list_nul"])
    ))]
    LintChain {
        /// Directory of SQL migration files (layout auto-detected or selected via --layout)
        #[arg(short, long, conflicts_with_all = ["files", "file_list_nul"])]
        dir: Option<PathBuf>,

        /// Directory layout for `--dir` discovery (auto, flat, prisma, diesel, drizzle, supabase, flyway, golang-migrate)
        #[arg(long, value_enum, conflicts_with_all = ["files", "file_list_nul"])]
        layout: Option<MigrationLayout>,

        /// Explicit SQL migration file(s) to analyze in the given order (repeatable)
        #[arg(short, long = "file", conflicts_with_all = ["dir", "file_list_nul"])]
        files: Vec<PathBuf>,

        /// Read NUL-delimited migration file paths (e.g. from `git diff -z`)
        #[arg(long = "file-list-nul", conflicts_with_all = ["dir", "files"])]
        file_list_nul: Option<PathBuf>,

        /// Read configuration from this file; otherwise use safe-migrate.toml when present
        #[arg(long)]
        config: Option<PathBuf>,

        #[arg(long, default_value = ".safe-migrate.cache")]
        cache: PathBuf,

        /// Bypass the local cache file and evaluate with conservative assumptions (skips cache-dependent checks)
        #[arg(long)]
        no_cache: bool,

        /// Require encrypted cache reading (overrides cache_encryption = false in TOML)
        #[arg(long, conflicts_with = "no_cache")]
        encrypted_cache: bool,

        /// Skip automatic synchronization configured in TOML for this run
        #[arg(long)]
        no_auto_sync: bool,

        /// Migration framework preset for default transaction assumptions (e.g. prisma, drizzle, flyway, diesel, sqlx, goose, alembic, rails, liquibase, supabase, golang-migrate)
        #[arg(long)]
        framework: Option<FrameworkPreset>,

        /// Assume each migration file executes inside an implicit transaction block
        #[arg(long, conflicts_with = "no_assume_in_transaction")]
        assume_in_transaction: bool,

        /// Disable implicit transaction block assumption (overrides framework preset and assume_in_transaction = true in TOML)
        #[arg(long, conflicts_with = "assume_in_transaction")]
        no_assume_in_transaction: bool,

        /// Escalate missing lock_timeout on ACCESS EXCLUSIVE DDL to Tier 1 (blocking)
        #[arg(long, conflicts_with = "no_strict_lock_timeout")]
        strict_lock_timeout: bool,

        /// Disable strict lock_timeout escalation (overrides strict_lock_timeout = true in TOML)
        #[arg(long, conflicts_with = "strict_lock_timeout")]
        no_strict_lock_timeout: bool,

        /// Assume a specific PostgreSQL version number (140000-199999 for PG 14-19; e.g. 160000 for PG 16)
        #[arg(long)]
        assume_pg_version: Option<u32>,

        /// Target database name for database-qualified operations such as REINDEX DATABASE
        #[arg(long)]
        target_database: Option<String>,

        /// Output results in JSON format for CI/CD integration
        #[arg(long, conflicts_with_all = ["interactive", "markdown"])]
        json: bool,

        /// Output a deterministic Markdown report for pull-request artifacts
        #[arg(long, conflicts_with_all = ["interactive", "json"])]
        markdown: bool,

        /// Launch an interactive terminal UI to browse violations
        #[arg(short, long, conflicts_with_all = ["json", "markdown"])]
        interactive: bool,

        /// Write JSON and Markdown reports to this directory in one analysis pass
        #[arg(long, conflicts_with_all = ["interactive", "json", "markdown"])]
        report_dir: Option<PathBuf>,
    },
    /// Sync PostgreSQL schema metadata and statistics into a local cache
    Sync {
        #[arg(long, default_value = ".safe-migrate.cache")]
        out: PathBuf,
        /// Read configuration from this file; otherwise use safe-migrate.toml when present
        #[arg(long)]
        config: Option<PathBuf>,
        /// Filter sync to specific schemas (comma-separated, e.g., --schemas public,auth)
        #[arg(long, value_delimiter = ',')]
        schemas: Option<Vec<String>>,
        /// Encrypt the written cache with SAFE_MIGRATE_CACHE_KEY (overrides TOML)
        #[arg(long)]
        encrypted_cache: bool,
    },
    /// Inspect a local cache without connecting to PostgreSQL
    Cache {
        #[command(subcommand)]
        command: CacheCommands,
    },
    /// List primary migration safety rules and their guidance
    Rules {
        /// Show one primary rule by its stable ID
        #[arg(long)]
        rule: Option<String>,
        /// Output the rule catalog as JSON
        #[arg(long)]
        json: bool,
        /// Read configuration from this file; otherwise use safe-migrate.toml when present
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum CacheCommands {
    /// Print cache provenance and a redacted contents summary
    Inspect {
        #[arg(long, default_value = ".safe-migrate.cache")]
        cache: PathBuf,
        /// Read configuration from this file; otherwise use safe-migrate.toml when present
        #[arg(long)]
        config: Option<PathBuf>,
        /// Require encrypted cache decryption (overrides cache_encryption = false in TOML)
        #[arg(long)]
        encrypted_cache: bool,
        /// Output the redacted summary as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone)]
enum OutputMode {
    Human,
    Json,
    Markdown,
    Interactive,
    Reports(PathBuf),
}

struct PreparedCache {
    baseline: Baseline,
    auto_sync: AutoSyncStatus,
}

impl OutputMode {
    fn from_flags(
        json: bool,
        markdown: bool,
        interactive: bool,
        report_dir: Option<PathBuf>,
    ) -> Self {
        if let Some(dir) = report_dir {
            Self::Reports(dir)
        } else if json {
            Self::Json
        } else if markdown {
            Self::Markdown
        } else if interactive {
            Self::Interactive
        } else {
            Self::Human
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {}", terminal_inline(&format!("{error:#}")));
        std::process::exit(1);
    }
}

/// Parses CLI arguments and dispatches to the requested subcommand (`init`, `lint`, `lint-chain`, `sync`, `cache inspect`, or `rules`).
fn run() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { command } => cli_init::run(command),
        Commands::Lint {
            file,
            config,
            cache,
            no_cache,
            encrypted_cache,
            no_auto_sync,
            framework,
            assume_in_transaction,
            no_assume_in_transaction,
            strict_lock_timeout,
            no_strict_lock_timeout,
            assume_pg_version,
            target_database,
            json,
            markdown,
            interactive,
            report_dir,
        } => run_lint(
            &file,
            config.as_deref(),
            &cache,
            no_cache,
            encrypted_cache,
            no_auto_sync,
            framework,
            assume_in_transaction,
            no_assume_in_transaction,
            strict_lock_timeout,
            no_strict_lock_timeout,
            assume_pg_version,
            target_database.as_deref(),
            OutputMode::from_flags(json, markdown, interactive, report_dir),
            cli.no_color,
        ),
        Commands::LintChain {
            dir,
            layout,
            files,
            file_list_nul,
            config,
            cache,
            no_cache,
            encrypted_cache,
            no_auto_sync,
            framework,
            assume_in_transaction,
            no_assume_in_transaction,
            strict_lock_timeout,
            no_strict_lock_timeout,
            assume_pg_version,
            target_database,
            json,
            markdown,
            interactive,
            report_dir,
        } => run_lint_chain(
            dir.as_deref(),
            layout.unwrap_or(MigrationLayout::Auto),
            &files,
            file_list_nul.as_deref(),
            config.as_deref(),
            &cache,
            no_cache,
            encrypted_cache,
            no_auto_sync,
            framework,
            assume_in_transaction,
            no_assume_in_transaction,
            strict_lock_timeout,
            no_strict_lock_timeout,
            assume_pg_version,
            target_database.as_deref(),
            OutputMode::from_flags(json, markdown, interactive, report_dir),
            cli.no_color,
        ),
        Commands::Sync {
            out,
            config,
            schemas,
            encrypted_cache,
        } => run_sync(&out, config.as_deref(), schemas.as_deref(), encrypted_cache),
        Commands::Cache { command } => match command {
            CacheCommands::Inspect {
                cache,
                config,
                encrypted_cache,
                json,
            } => run_cache_inspect(&cache, config.as_deref(), encrypted_cache, json),
        },
        Commands::Rules { rule, json, config } => {
            run_rules(rule.as_deref(), json, config.as_deref())
        }
    }
}

fn rule_descriptor_json(rule: &Rule) -> serde_json::Value {
    let mut effective = serde_json::json!({ "enabled": rule.enabled });
    if let Some(value) = rule.tier1_threshold_rows {
        effective["tier1_threshold_rows"] = serde_json::json!(value);
    }
    if let Some(value) = rule.tier2_threshold_rows {
        effective["tier2_threshold_rows"] = serde_json::json!(value);
    }
    serde_json::json!({
        "id": rule.id,
        "title": rule.title,
        "summary": rule.summary,
        "impact": rule.impact,
        "default_tier": format!("{:?}", rule.default_tier),
        "recipe": rule.recipe,
        "supported_configuration_fields": rule.supported_configuration_fields,
        "default_enabled": rule.default_enabled,
        "effective": effective,
    })
}

fn rules_separator() -> String {
    let width = terminal_size::terminal_size()
        .map(|(width, _)| width.0 as usize)
        .unwrap_or(80)
        .max(60);
    "-".repeat((width as f32 * 0.82) as usize)
}

/// Implements `safe-migrate rules`, printing either the full rule table or detailed documentation for one rule.
fn run_rules(rule_id: Option<&str>, json: bool, config_path: Option<&Path>) -> Result<()> {
    let config = load_config(config_path)?;
    let all_rules = api::rules(&config).map_err(anyhow::Error::new)?;
    let rules: Vec<_> = match rule_id {
        Some(id) => vec![
            all_rules
                .into_iter()
                .find(|rule| rule.id == id)
                .ok_or_else(|| {
                    anyhow!(
                        "Unknown primary rule ID '{}'. Valid primary rule IDs: {}",
                        id,
                        api::rules(&config)
                            .expect("validated configuration must list rules")
                            .iter()
                            .map(|rule| rule.id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })?,
        ],
        None => all_rules,
    };

    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if json {
        let payload = serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": RULES_JSON_SCHEMA_VERSION,
            "rules": rules.iter().map(rule_descriptor_json).collect::<Vec<_>>(),
        }))?;
        let _ = ignore_broken_pipe(writeln!(out, "{payload}"))?;
        return Ok(());
    }

    for (index, rule) in rules.iter().enumerate() {
        if index > 0
            && (ignore_broken_pipe(writeln!(out))?
                || ignore_broken_pipe(writeln!(out, "{}", rules_separator()))?
                || ignore_broken_pipe(writeln!(out))?)
        {
            return Ok(());
        }
        if ignore_broken_pipe(writeln!(out, "{} ({})", rule.title, rule.id))?
            || ignore_broken_pipe(writeln!(out, "  Summary: {}", rule.summary))?
            || ignore_broken_pipe(writeln!(out, "  Impact: {}", rule.impact))?
            || ignore_broken_pipe(writeln!(out, "  Default tier: {:?}", rule.default_tier))?
            || ignore_broken_pipe(writeln!(out, "  Default enabled: {}", rule.default_enabled))?
            || ignore_broken_pipe(writeln!(out, "  Recipe: {}", rule.recipe))?
        {
            return Ok(());
        }
        if ignore_broken_pipe(writeln!(
            out,
            "  Configuration: {}",
            rule.supported_configuration_fields
                .iter()
                .map(|field| field.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))? {
            return Ok(());
        }
        let mut effective = vec![format!("enabled={}", rule.enabled)];
        if let Some(value) = rule.tier1_threshold_rows {
            effective.push(format!("tier1_threshold_rows={value}"));
        }
        if let Some(value) = rule.tier2_threshold_rows {
            effective.push(format!("tier2_threshold_rows={value}"));
        }
        if ignore_broken_pipe(writeln!(out, "  Effective: {}", effective.join(", ")))? {
            return Ok(());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_lint(
    file: &Path,
    config_path: Option<&Path>,
    cache: &Path,
    no_cache: bool,
    encrypted_cache: bool,
    no_auto_sync: bool,
    framework: Option<FrameworkPreset>,
    assume_in_transaction: bool,
    no_assume_in_transaction: bool,
    strict_lock_timeout: bool,
    no_strict_lock_timeout: bool,
    assume_pg_version: Option<u32>,
    target_database: Option<&str>,
    output_mode: OutputMode,
    no_color: bool,
) -> Result<()> {
    validate_chain_file_path(file, false)?;
    let sql = read_migration_sql(file)?;
    let mut config = load_config(config_path)?;
    if encrypted_cache {
        config = config.with_cache_encryption(true);
    }
    if let Some(framework) = framework {
        config = config.with_framework(framework);
    }
    if assume_in_transaction {
        config = config.with_assume_in_transaction(true);
    } else if no_assume_in_transaction {
        config = config.with_assume_in_transaction(false);
    }
    if strict_lock_timeout {
        config = config.with_strict_lock_timeout(true);
    } else if no_strict_lock_timeout {
        config = config.with_strict_lock_timeout(false);
    }
    if let Some(version) = assume_pg_version {
        config = config.with_assumed_postgres_version(version);
    }
    if let Some(database) = target_database {
        config = config.with_target_database(database);
    }
    api::validate_config(&config).map_err(anyhow::Error::new)?;
    let PreparedCache {
        baseline,
        auto_sync,
    } = prepare_cache(&config, cache, no_cache, no_auto_sync)?;

    eprintln!("Analyzing migration: {}", display_path(file));

    let outcome = api::analyze(&config, file.display().to_string(), sql, &baseline)
        .map_err(anyhow::Error::new)?;

    finish_analysis(outcome, auto_sync, output_mode, no_color)
}

fn read_migration_sql(path: &Path) -> Result<String> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read migration file: {}", path.display()))?;
    Ok(cli_layout::extract_up_migration_sql(&raw))
}

/// Validates a migration file path for `lint-chain --file` / `--file-list-nul`,
/// rejecting symlinks and (when `confine_to_cwd` is true) path traversal escaping
/// the current workspace directory.
fn validate_chain_file_path(path: &Path, confine_to_cwd: bool) -> Result<()> {
    if confine_to_cwd
        && (path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)))
    {
        anyhow::bail!(
            "Refusing migration path outside workspace root: {}",
            display_path(path)
        );
    }
    // Walk relative ancestors so workspace-relative paths cannot traverse a
    // symlinked subdirectory; skip OS root ancestors for explicit absolute
    // paths (e.g. macOS `/var -> /private/var`, `/tmp -> /private/tmp`).
    if !path.is_absolute() {
        let mut check_ancestors = Vec::new();
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() || ancestor == Path::new(".") {
                continue;
            }
            check_ancestors.push(ancestor);
        }
        for ancestor in check_ancestors.into_iter().rev() {
            let ameta = fs::symlink_metadata(ancestor).with_context(|| {
                format!("Failed to inspect migration path: {}", ancestor.display())
            })?;
            if ameta.file_type().is_symlink() {
                anyhow::bail!(
                    "Refusing to analyze symlink migration path: {}",
                    display_path(ancestor)
                );
            }
        }
    }
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("Failed to inspect migration file: {}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to analyze symlink migration path: {}",
            display_path(path)
        );
    }
    if !meta.file_type().is_file() {
        anyhow::bail!(
            "Migration path is not a regular file: {}",
            display_path(path)
        );
    }
    if confine_to_cwd {
        let cwd = std::env::current_dir()
            .and_then(fs::canonicalize)
            .context("Failed to resolve workspace root")?;
        let canonical = fs::canonicalize(path).with_context(|| {
            format!("Failed to canonicalize migration file: {}", path.display())
        })?;
        if !canonical.starts_with(&cwd) {
            anyhow::bail!(
                "Refusing migration path escaping workspace root: {}",
                display_path(path)
            );
        }
    }
    Ok(())
}

/// Resolves the ordered list of `.sql` migration file paths for `lint-chain` from
/// `--dir`, repeatable `--file`, or `--file-list-nul`.
fn resolve_chain_files(
    dir: Option<&Path>,
    layout: MigrationLayout,
    framework_hint: Option<FrameworkPreset>,
    explicit_files: &[PathBuf],
    file_list_nul: Option<&Path>,
) -> Result<(Vec<PathBuf>, String)> {
    if let Some(dir) = dir {
        let discovered =
            cli_layout::discover_dir_migrations(dir, layout, framework_hint, |path| {
                validate_chain_file_path(path, false)
            })?;
        let label = match discovered.effective_layout {
            MigrationLayout::Flat => format!("in: {}", display_path(dir)),
            other => format!("in: {} (layout: {})", display_path(dir), other.as_str()),
        };
        return Ok((discovered.paths, label));
    }

    if !explicit_files.is_empty() {
        for path in explicit_files {
            validate_chain_file_path(path, false)?;
        }
        return Ok((
            explicit_files.to_vec(),
            format!("({} file(s))", explicit_files.len()),
        ));
    }

    if let Some(list_path) = file_list_nul {
        let raw = fs::read(list_path)
            .with_context(|| format!("Failed to read NUL file list: {}", list_path.display()))?;
        let mut paths = Vec::new();
        for chunk in raw.split(|b| *b == 0) {
            if chunk.is_empty() {
                continue;
            }
            #[cfg(unix)]
            let path = {
                use std::os::unix::ffi::OsStringExt;
                PathBuf::from(std::ffi::OsString::from_vec(chunk.to_vec()))
            };
            #[cfg(not(unix))]
            let path = {
                let s = std::str::from_utf8(chunk)
                    .context("Non-UTF-8 path entry in --file-list-nul")?;
                PathBuf::from(s)
            };
            validate_chain_file_path(&path, true)?;
            paths.push(path);
        }
        if paths.is_empty() {
            anyhow::bail!("No migration files listed in {}", display_path(list_path));
        }
        let paths = cli_layout::order_file_list(paths)?;
        if paths.is_empty() {
            anyhow::bail!(
                "No forward migration files listed in {}",
                display_path(list_path)
            );
        }
        let label = format!("({} file(s) from {})", paths.len(), display_path(list_path));
        return Ok((paths, label));
    }

    anyhow::bail!(
        "lint-chain requires one of --dir <DIR>, --file <PATH>, or --file-list-nul <PATH>"
    );
}

/// Implements `safe-migrate lint-chain`, evaluating an ordered sequence of migration files.
#[allow(clippy::too_many_arguments)]
fn run_lint_chain(
    dir: Option<&Path>,
    layout: MigrationLayout,
    files: &[PathBuf],
    file_list_nul: Option<&Path>,
    config_path: Option<&Path>,
    cache: &Path,
    no_cache: bool,
    encrypted_cache: bool,
    no_auto_sync: bool,
    framework: Option<FrameworkPreset>,
    assume_in_transaction: bool,
    no_assume_in_transaction: bool,
    strict_lock_timeout: bool,
    no_strict_lock_timeout: bool,
    assume_pg_version: Option<u32>,
    target_database: Option<&str>,
    output_mode: OutputMode,
    no_color: bool,
) -> Result<()> {
    let mut config = load_config(config_path)?;
    if encrypted_cache {
        config = config.with_cache_encryption(true);
    }
    if let Some(framework) = framework {
        config = config.with_framework(framework);
    }
    if assume_in_transaction {
        config = config.with_assume_in_transaction(true);
    } else if no_assume_in_transaction {
        config = config.with_assume_in_transaction(false);
    }
    if strict_lock_timeout {
        config = config.with_strict_lock_timeout(true);
    } else if no_strict_lock_timeout {
        config = config.with_strict_lock_timeout(false);
    }
    if let Some(version) = assume_pg_version {
        config = config.with_assumed_postgres_version(version);
    }
    if let Some(database) = target_database {
        config = config.with_target_database(database);
    }
    api::validate_config(&config).map_err(anyhow::Error::new)?;

    let (paths, label) =
        resolve_chain_files(dir, layout, config.framework(), files, file_list_nul)?;

    let mut migrations = Vec::with_capacity(paths.len());
    for path in paths {
        let filename = path.display().to_string();
        let sql = read_migration_sql(&path)?;
        migrations.push((filename, sql));
    }
    let PreparedCache {
        baseline,
        auto_sync,
    } = prepare_cache(&config, cache, no_cache, no_auto_sync)?;

    eprintln!("Analyzing migration chain {label}");

    let outcome = api::analyze_chain(
        &config,
        migrations
            .into_iter()
            .map(|(filename, sql)| Migration::new(filename, sql)),
        &baseline,
    )
    .map_err(anyhow::Error::new)?;

    finish_analysis(outcome, auto_sync, output_mode, no_color)
}

pub(crate) fn ignore_broken_pipe(res: std::io::Result<()>) -> Result<bool> {
    match res {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(err.into()),
    }
}

fn run_sync(
    out: &Path,
    config_path: Option<&Path>,
    schemas: Option<&[String]>,
    encrypted_cache: bool,
) -> Result<()> {
    let mut config = load_config(config_path)?;
    if encrypted_cache {
        config = config.with_cache_encryption(true);
    }
    let effective_schemas = schemas.or(config.schema_scope());

    use std::io::Write;
    {
        let mut stdout = std::io::stdout().lock();
        let _ = ignore_broken_pipe(writeln!(
            stdout,
            "Syncing PostgreSQL schema metadata and statistics..."
        ))?;
        if let Some(schemas) = effective_schemas {
            let _ = ignore_broken_pipe(writeln!(
                stdout,
                "Filtering to schemas: {}",
                terminal_inline(&schemas.join(", "))
            ))?;
        }
    }
    api::sync(out, &config, schemas).map_err(anyhow::Error::new)?;
    {
        let mut stdout = std::io::stdout().lock();
        let _ = ignore_broken_pipe(writeln!(
            stdout,
            "[ SAFE ] Cache successfully written to {}",
            display_path(out)
        ))?;
    }
    Ok(())
}

fn run_cache_inspect(
    cache_path: &Path,
    config_path: Option<&Path>,
    encrypted_cache: bool,
    json: bool,
) -> Result<()> {
    let mut config = load_config(config_path)?;
    if encrypted_cache {
        config = config.with_cache_encryption(true);
    }
    let inspection = Baseline::load(cache_path, &config)
        .map_err(anyhow::Error::new)?
        .inspect();

    if json {
        use std::io::Write;
        let payload = serde_json::to_string_pretty(&inspection)?;
        let mut stdout = std::io::stdout().lock();
        let _ = ignore_broken_pipe(writeln!(stdout, "{payload}"))?;
    } else {
        print_cache_inspection(cache_path, &inspection)?;
    }
    Ok(())
}
/// Prints a human-readable summary of a `.safe-migrate.cache` snapshot for `safe-migrate cache inspect`.
fn print_cache_inspection(cache_path: &Path, inspection: &BaselineInspection) -> Result<()> {
    use std::fmt::Write as _;
    use std::io::Write as _;

    let mut buf = String::new();
    let _ = writeln!(buf, "Cache: {}", display_path(cache_path));
    let _ = writeln!(
        buf,
        "Format version: {}",
        match (inspection.format_version, inspection.format_minor_version) {
            (Some(major), Some(minor)) if minor > 0 => format!("{major}.{minor}"),
            (Some(major), _) => major.to_string(),
            (None, _) => "unavailable".to_owned(),
        }
    );
    let _ = writeln!(
        buf,
        "Encryption: {}",
        if inspection.encrypted {
            "enabled"
        } else {
            "disabled"
        }
    );
    let _ = writeln!(
        buf,
        "Created at (Unix seconds): {}",
        inspection
            .created_at_unix_secs
            .map_or_else(|| "unknown".to_string(), |value| value.to_string())
    );
    let _ = writeln!(
        buf,
        "Age: {}",
        inspection.age_seconds.map_or_else(
            || "unknown".to_string(),
            |seconds| format!("{} seconds", seconds)
        )
    );
    let _ = writeln!(
        buf,
        "Source database: {}",
        terminal_inline(inspection.source_database.as_deref().unwrap_or("unknown"))
    );
    let schema_scope = inspection
        .schemas
        .as_deref()
        .map(|schemas| schemas.join(", "))
        .unwrap_or_else(|| "all non-system schemas".to_string());
    let _ = writeln!(buf, "Schema scope: {}", terminal_inline(&schema_scope));
    let _ = writeln!(
        buf,
        "Catalog coverage: {}",
        inspection
            .coverage
            .families
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        buf,
        "Search path: {}",
        terminal_inline(&inspection.search_path.join(", "))
    );
    let _ = writeln!(
        buf,
        "PostgreSQL version: {}",
        inspection
            .postgresql_version_num
            .map_or_else(|| "unknown".to_string(), |value| value.to_string())
    );
    let _ = writeln!(
        buf,
        "Observed lock_timeout: {}",
        inspection
            .observed_settings
            .lock_timeout_ms
            .map_or_else(|| "unknown".to_string(), |value| format!("{value} ms"))
    );
    let _ = writeln!(
        buf,
        "Observed statement_timeout: {}",
        inspection
            .observed_settings
            .statement_timeout_ms
            .map_or_else(|| "unknown".to_string(), |value| format!("{value} ms"))
    );
    let contents = &inspection.contents;
    let _ = writeln!(buf);
    let _ = writeln!(buf, "Contents (counts only):");
    let _ = writeln!(buf, "  Database objects");
    let _ = writeln!(buf, "    {:<22} {}", "Schemas:", contents.schemas);
    let _ = writeln!(buf, "    {:<22} {}", "Sequences:", contents.sequences);
    let _ = writeln!(buf, "    {:<22} {}", "Relations:", contents.relations);
    let _ = writeln!(buf, "      {:<20} {}", "Tables:", contents.tables);
    let _ = writeln!(buf, "      {:<20} {}", "Views:", contents.views);
    let _ = writeln!(
        buf,
        "      {:<20} {}",
        "Materialized views:", contents.materialized_views
    );
    let _ = writeln!(
        buf,
        "      {:<20} {}",
        "Foreign tables:", contents.foreign_tables
    );
    let _ = writeln!(buf, "    {:<22} {}", "Columns:", contents.columns);
    let _ = writeln!(buf, "    {:<22} {}", "Indexes:", contents.indexes);
    let _ = writeln!(buf, "    {:<22} {}", "Constraints:", contents.constraints);
    let _ = writeln!(
        buf,
        "    {:<22} {}",
        "Constraint keys:", contents.constraint_keys
    );
    let _ = writeln!(buf, "    {:<22} {}", "Foreign keys:", contents.foreign_keys);
    let _ = writeln!(buf, "    {:<22} {}", "Triggers:", contents.triggers);
    let _ = writeln!(buf, "    {:<22} {}", "Types:", contents.types);
    let _ = writeln!(buf, "    {:<22} {}", "Casts:", contents.casts);
    let _ = writeln!(
        buf,
        "    {:<22} {}",
        "Extended statistics:", contents.extended_statistics
    );
    let _ = writeln!(buf);
    let _ = writeln!(buf, "  Routines");
    let _ = writeln!(buf, "    {:<22} {}", "Functions:", contents.functions);
    let _ = writeln!(buf, "    {:<22} {}", "Procedures:", contents.procedures);
    let _ = writeln!(buf, "    {:<22} {}", "Aggregates:", contents.aggregates);
    let _ = writeln!(
        buf,
        "    {:<22} {}",
        "Window functions:", contents.window_functions
    );
    let _ = writeln!(buf);
    let _ = writeln!(buf, "  Replication");
    let _ = writeln!(buf, "    {:<22} {}", "Publications:", contents.publications);
    let _ = writeln!(
        buf,
        "    {:<22} {}",
        "Subscriptions:", contents.subscriptions
    );
    let _ = writeln!(buf);
    let _ = writeln!(buf, "  Security and graph");
    let _ = writeln!(buf, "    {:<22} {}", "Roles:", contents.roles);
    let _ = writeln!(buf, "    {:<22} {}", "Dependencies:", contents.dependencies);
    let _ = writeln!(
        buf,
        "    {:<22} {}",
        "Inheritance edges:", contents.inheritances
    );
    let _ = writeln!(
        buf,
        "    {:<22} {}",
        "Routine dependencies:", contents.routine_dependencies
    );
    let _ = writeln!(buf);
    let _ = writeln!(
        buf,
        "Redaction: this summary intentionally omits object, column, role, and dependency names; cache files still contain that metadata and must be handled as sensitive."
    );
    let mut stdout = std::io::stdout().lock();
    let _ = ignore_broken_pipe(stdout.write_all(buf.as_bytes()))?;
    Ok(())
}

fn load_config(path: Option<&Path>) -> Result<Config> {
    let default_path = Path::new("safe-migrate.toml");
    let (config, loaded_path) = match path {
        Some(path) => (Config::load_required_from_file(path), path),
        None => (Config::load_from_file(default_path), default_path),
    };
    let config = config
        .with_context(|| format!("Failed to load configuration: {}", loaded_path.display()))?;
    api::validate_config(&config)
        .map_err(anyhow::Error::new)
        .with_context(|| {
            format!(
                "Failed to validate configuration: {}",
                loaded_path.display()
            )
        })?;
    Ok(config)
}

fn prepare_cache(
    config: &Config,
    cache: &Path,
    no_cache: bool,
    no_auto_sync: bool,
) -> Result<PreparedCache> {
    let auto_sync = maybe_auto_sync(config, cache, no_cache, no_auto_sync);
    let baseline = if no_cache {
        eprintln!(
            "[ INFO ] --no-cache passed. Running with conservative assumptions (table sizes, existing indexes, and dependency checks skipped)."
        );
        Baseline::unavailable()
    } else {
        match fs::symlink_metadata(cache) {
            Ok(_) => Baseline::load(cache, config).map_err(anyhow::Error::new)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if config.cache_encryption() {
                    let raw_key = zeroize::Zeroizing::new(
                        std::env::var("SAFE_MIGRATE_CACHE_KEY").with_context(|| {
                            "SAFE_MIGRATE_CACHE_KEY must contain a 64-character hexadecimal key when cache_encryption is enabled"
                        })?,
                    );
                    let _ = api::CacheKey::from_hex(&raw_key).map_err(anyhow::Error::new)?;
                }
                eprintln!(
                    "[ WARN ] No schema cache found. Running with conservative assumptions (table sizes, existing indexes, and dependency checks skipped). Run `safe-migrate sync` for full accuracy."
                );
                Baseline::unavailable()
            }
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "Failed to inspect cache path {}",
                    display_path(cache)
                )));
            }
        }
    };
    let baseline_stale = baseline.is_stale(config.stale_stats_days());
    if baseline_stale {
        eprintln!(
            "[ WARN ] Database cache is stale. Run `safe-migrate sync` before relying on baseline-aware results."
        );
    }
    Ok(PreparedCache {
        baseline,
        auto_sync,
    })
}

fn maybe_auto_sync(
    config: &Config,
    cache: &Path,
    no_cache: bool,
    no_auto_sync: bool,
) -> AutoSyncStatus {
    if !config.auto_sync() {
        return AutoSyncStatus::NotRequested;
    }

    if no_cache {
        eprintln!("[ INFO ] --no-cache bypasses configured automatic cache sync.");
        return AutoSyncStatus::Bypassed;
    }

    if no_auto_sync {
        eprintln!("[ INFO ] --no-auto-sync bypasses configured automatic cache sync.");
        return AutoSyncStatus::Bypassed;
    }

    eprintln!(
        "[ INFO ] Automatic cache sync enabled. Refreshing {}.",
        display_path(cache)
    );
    match api::sync(cache, config, None) {
        Ok(()) => AutoSyncStatus::Refreshed,
        Err(error) => {
            eprintln!("[ WARN ] Automatic cache sync failed: {error}");
            if cache.exists() {
                eprintln!("         Continuing with the previous cache.");
            } else {
                eprintln!(
                    "         No usable cache is available; continuing with uncertain analysis."
                );
            }
            AutoSyncStatus::Failed
        }
    }
}

/// Formats and prints the final [`AnalysisOutcome`] (human, JSON, Markdown, report-dir, or interactive TUI)
/// and exits with code 2 (`EXIT_BLOCKING_FINDINGS`) when blocking Tier 1 findings occur.
fn finish_analysis(
    outcome: AnalysisOutcome,
    auto_sync: AutoSyncStatus,
    output_mode: OutputMode,
    no_color: bool,
) -> Result<()> {
    let outcome = outcome.with_auto_sync_status(auto_sync);
    let should_halt = outcome.should_halt();
    match output_mode {
        OutputMode::Human => {
            if no_color {
                outcome.print_human_without_color();
            } else {
                outcome.print_human();
            }
        }
        OutputMode::Json => {
            use std::io::Write;
            let payload = serde_json::to_string_pretty(&outcome.json())?;
            let mut stdout = std::io::stdout().lock();
            let _ = ignore_broken_pipe(writeln!(stdout, "{payload}"))?;
        }
        OutputMode::Markdown => {
            use std::io::Write;
            let payload = outcome.markdown();
            let mut stdout = std::io::stdout().lock();
            let _ = ignore_broken_pipe(writeln!(stdout, "{payload}"))?;
        }
        OutputMode::Interactive => {
            outcome.run_interactive().map_err(anyhow::Error::new)?;
        }
        OutputMode::Reports(dir) => {
            if dir
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(anyhow::anyhow!(
                    "Refusing to write reports into symlink directory: {}",
                    dir.display()
                ));
            }
            fs::create_dir_all(&dir)
                .with_context(|| format!("Failed to create report directory: {}", dir.display()))?;
            let json_path = dir.join("safe-migrate-report.json");
            let markdown_path = dir.join("safe-migrate-report.md");
            write_report_file_atomically(
                &dir,
                &json_path,
                serde_json::to_string_pretty(&outcome.json())?.as_bytes(),
                "JSON report",
            )?;
            write_report_file_atomically(
                &dir,
                &markdown_path,
                outcome.markdown().as_bytes(),
                "Markdown report",
            )?;
            eprintln!("[ INFO ] Wrote reports to {}", display_path(&dir));
        }
    }

    if should_halt {
        std::process::exit(EXIT_BLOCKING_FINDINGS);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Cli, Commands, MigrationLayout, display_path, resolve_chain_files, terminal_inline,
    };
    use clap::Parser;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn terminal_values_render_controls_inertly() {
        assert_eq!(terminal_inline("cache\x1b[2J\r\n"), "cache\\u{1b}[2J\\r\\n");
        assert_eq!(terminal_inline("café_日本"), "café_日本");
        assert_eq!(display_path(Path::new("cache\x1b[2J")), "cache\\u{1b}[2J");
    }

    #[test]
    fn cli_parses_encrypted_cache_and_lint_chain_file_modes() {
        let cli = Cli::try_parse_from([
            "safe-migrate",
            "lint-chain",
            "--file",
            "a.sql",
            "--file",
            "b.sql",
            "--encrypted-cache",
        ])
        .expect("lint-chain --file --encrypted-cache should parse");
        match cli.command {
            Commands::LintChain {
                dir,
                files,
                file_list_nul,
                encrypted_cache,
                ..
            } => {
                assert!(dir.is_none());
                assert!(file_list_nul.is_none());
                assert_eq!(files, vec![PathBuf::from("a.sql"), PathBuf::from("b.sql")]);
                assert!(encrypted_cache);
            }
            other => panic!("expected LintChain, got {other:?}"),
        }

        // --encrypted-cache conflicts with --no-cache.
        assert!(
            Cli::try_parse_from([
                "safe-migrate",
                "lint",
                "--file",
                "a.sql",
                "--encrypted-cache",
                "--no-cache",
            ])
            .is_err()
        );

        // --dir conflicts with --file and --file-list-nul.
        assert!(
            Cli::try_parse_from([
                "safe-migrate",
                "lint-chain",
                "--dir",
                "migrations",
                "--file",
                "a.sql",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "safe-migrate",
                "lint-chain",
                "--file-list-nul",
                "files.bin",
                "--file",
                "a.sql",
            ])
            .is_err()
        );

        // --layout works with --dir and conflicts with --file / --file-list-nul.
        let layout_cli = Cli::try_parse_from([
            "safe-migrate",
            "lint-chain",
            "--dir",
            "prisma/migrations",
            "--layout",
            "prisma",
        ])
        .expect("lint-chain --dir --layout prisma should parse");
        match layout_cli.command {
            Commands::LintChain { layout, .. } => {
                assert_eq!(layout, Some(MigrationLayout::Prisma));
            }
            other => panic!("expected LintChain, got {other:?}"),
        }
        assert!(
            Cli::try_parse_from([
                "safe-migrate",
                "lint-chain",
                "--file",
                "a.sql",
                "--layout",
                "prisma",
            ])
            .is_err()
        );
    }

    #[test]
    fn resolve_chain_files_rejects_symlinks_and_parent_traversal() {
        let temp = tempfile::tempdir().expect("tempdir");
        let temp_root = temp.path().canonicalize().expect("canonicalize tempdir");
        let real_sql = temp_root.join("001.sql");
        fs::write(&real_sql, "SELECT 1;").expect("write sql");

        let (resolved, _) = resolve_chain_files(
            None,
            MigrationLayout::Auto,
            None,
            std::slice::from_ref(&real_sql),
            None,
        )
        .expect("real file");
        assert_eq!(resolved, vec![real_sql.clone()]);

        #[cfg(unix)]
        {
            let link_sql = temp_root.join("link.sql");
            std::os::unix::fs::symlink(&real_sql, &link_sql).expect("symlink");
            let err = resolve_chain_files(
                None,
                MigrationLayout::Auto,
                None,
                std::slice::from_ref(&link_sql),
                None,
            )
            .expect_err("symlink must be rejected");
            assert!(err.to_string().contains("symlink"));

            // Absolute paths under an OS-level symlinked ancestor (like macOS
            // `/var -> /private/var`) must still work for regular files.
            let dir_link = temp_root.join("alias_dir");
            std::os::unix::fs::symlink(&temp_root, &dir_link).expect("dir symlink");
            super::validate_chain_file_path(&dir_link.join("001.sql"), false)
                .expect("regular file under absolute symlinked ancestor must be accepted");
            let err = super::validate_chain_file_path(&dir_link.join("link.sql"), false)
                .expect_err("symlinked file under absolute ancestor must still be rejected");
            assert!(err.to_string().contains("symlink"));
        }

        let traversal_list = temp_root.join("list.bin");
        fs::write(&traversal_list, b"../escape.sql\0").expect("write nul list");
        let err = resolve_chain_files(
            None,
            MigrationLayout::Auto,
            None,
            &[],
            Some(&traversal_list),
        )
        .expect_err("parent dir traversal in --file-list-nul must be rejected");
        assert!(err.to_string().contains("outside workspace root"));
    }
}
