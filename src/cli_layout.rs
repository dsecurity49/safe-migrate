//! Layout-aware SQL migration discovery for `safe-migrate lint-chain --dir`.

use anyhow::{Context, Result};
use clap::ValueEnum;
use safe_migrate::api::FrameworkPreset;
use std::cmp::Ordering;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum subdirectory nesting depth traversed when discovering recursive
/// migration layouts (such as Flyway).
const MAX_RECURSION_DEPTH: usize = 32;

/// Directory layout strategy for `safe-migrate lint-chain --dir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MigrationLayout {
    /// Auto-detect Prisma, Diesel, Drizzle, Flyway, Supabase, or golang-migrate layout, falling back to flat `.sql` files.
    Auto,
    /// Top-level `.sql` files sorted lexicographically by filename.
    Flat,
    /// Prisma Migrate (`<timestamp>_<name>/migration.sql`).
    Prisma,
    /// Diesel (`<version>_<name>/up.sql`, excluding `down.sql`).
    Diesel,
    /// Drizzle Kit (`*.sql` or `<timestamp>_<name>/migration.sql`, excluding `meta/`).
    Drizzle,
    /// Supabase CLI (`<timestamp>_<name>.sql`).
    Supabase,
    /// Flyway (recursive `V<ver>__<desc>.sql` by version, then `R__<desc>.sql` by description; excludes `U*__*.sql`).
    Flyway,
    /// golang-migrate (`<version>_<name>.up.sql`, excluding `*.down.sql`).
    GolangMigrate,
}

impl MigrationLayout {
    /// Canonical lowercase identifier used in status labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Flat => "flat",
            Self::Prisma => "prisma",
            Self::Diesel => "diesel",
            Self::Drizzle => "drizzle",
            Self::Supabase => "supabase",
            Self::Flyway => "flyway",
            Self::GolangMigrate => "golang-migrate",
        }
    }

    /// Maps a [`FrameworkPreset`] to its corresponding directory layout when one applies.
    fn from_framework(preset: FrameworkPreset) -> Option<Self> {
        match preset {
            FrameworkPreset::Prisma => Some(Self::Prisma),
            FrameworkPreset::Diesel => Some(Self::Diesel),
            FrameworkPreset::Drizzle => Some(Self::Drizzle),
            FrameworkPreset::Supabase => Some(Self::Supabase),
            FrameworkPreset::Flyway => Some(Self::Flyway),
            FrameworkPreset::GolangMigrate => Some(Self::GolangMigrate),
            _ => None,
        }
    }
}

/// Result of discovering migration files in a directory.
#[derive(Debug, PartialEq, Eq)]
pub struct DiscoveredMigrations {
    pub paths: Vec<PathBuf>,
    pub effective_layout: MigrationLayout,
}

/// Discovers ordered SQL migration files inside `dir` according to `layout`.
///
/// When `layout` is [`MigrationLayout::Auto`], the directory structure is
/// inspected to detect Prisma, Diesel, Drizzle, Flyway, Supabase, or golang-migrate layouts,
/// falling back to [`MigrationLayout::Flat`]. Every returned path is validated
/// with `validate_file` before returning.
pub fn discover_dir_migrations<F>(
    dir: &Path,
    layout: MigrationLayout,
    framework_hint: Option<FrameworkPreset>,
    mut validate_file: F,
) -> Result<DiscoveredMigrations>
where
    F: FnMut(&Path) -> Result<()>,
{
    let dir_meta = fs::symlink_metadata(dir)
        .with_context(|| format!("Failed to inspect directory: {}", crate::display_path(dir)))?;
    if dir_meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to traverse symlink migration directory: {}",
            crate::display_path(dir)
        );
    }
    if !dir_meta.file_type().is_dir() {
        anyhow::bail!(
            "Migration path is not a directory: {}",
            crate::display_path(dir)
        );
    }

    let effective_layout = match layout {
        MigrationLayout::Auto => detect_layout(dir, framework_hint)?,
        explicit => explicit,
    };

    let paths = match effective_layout {
        MigrationLayout::Flat | MigrationLayout::Supabase => collect_flat_sql(dir)?,
        MigrationLayout::Prisma => collect_named_subdir_file(dir, "migration.sql")?,
        MigrationLayout::Diesel => collect_named_subdir_file(dir, "up.sql")?,
        MigrationLayout::Drizzle => collect_drizzle(dir)?,
        MigrationLayout::Flyway => collect_flyway(dir)?,
        MigrationLayout::GolangMigrate => collect_golang_migrate(dir)?,
        MigrationLayout::Auto => unreachable!("detect_layout never returns Auto"),
    };

    if paths.is_empty() {
        anyhow::bail!("{}", empty_dir_message(dir, effective_layout));
    }

    for path in &paths {
        validate_file(path)?;
    }

    Ok(DiscoveredMigrations {
        paths,
        effective_layout,
    })
}

fn empty_dir_message(dir: &Path, layout: MigrationLayout) -> String {
    let display = crate::display_path(dir);
    match layout {
        MigrationLayout::Prisma => {
            format!("No Prisma migration files (*/migration.sql) found in {display}")
        }
        MigrationLayout::Diesel => {
            format!("No Diesel migration files (*/up.sql) found in {display}")
        }
        MigrationLayout::Drizzle => {
            format!("No Drizzle migration files found in {display}")
        }
        MigrationLayout::Flyway => {
            format!("No Flyway forward migration files (V*__*.sql or R__*.sql) found in {display}")
        }
        MigrationLayout::GolangMigrate => {
            format!("No golang-migrate forward migration files (*.up.sql) found in {display}")
        }
        MigrationLayout::Supabase => {
            format!("No Supabase .sql migration files found in {display}")
        }
        MigrationLayout::Flat | MigrationLayout::Auto => {
            format!("No .sql migration files found in {display}")
        }
    }
}

fn is_hidden_name(name: &std::ffi::OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().starts_with(b".")
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().starts_with('.')
    }
}

fn has_case_insensitive_suffix(path: &Path, suffix: &str) -> bool {
    debug_assert!(suffix.is_ascii());
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let bytes = name.as_bytes();
            bytes.len() >= suffix.len()
                && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
        })
}

fn is_golang_migrate_up_sql(path: &Path) -> bool {
    has_case_insensitive_suffix(path, ".up.sql")
}

fn is_golang_migrate_down_sql(path: &Path) -> bool {
    has_case_insensitive_suffix(path, ".down.sql")
}

fn is_diesel_down_sql(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("down.sql"))
}

fn has_sql_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"))
}

/// Returns `true` when a symlink points to a directory, is broken/dangling,
/// or has a `.sql` extension (all of which must be rejected during traversal).
fn is_disallowed_symlink(path: &Path) -> bool {
    has_sql_extension(path) || fs::metadata(path).map(|m| m.is_dir()).unwrap_or(true)
}

fn read_dir_entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("Failed to read directory: {}", crate::display_path(dir)))?
    {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read an entry in directory: {}",
                crate::display_path(dir)
            )
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Returns `true` when a `meta/` directory looks like Drizzle Kit metadata
/// (contains `_journal.json` or any `*_snapshot.json` file).
fn is_drizzle_meta_dir(meta_dir: &Path) -> bool {
    if fs::symlink_metadata(meta_dir.join("_journal.json"))
        .is_ok_and(|meta| meta.file_type().is_file())
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(meta_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with("_snapshot.json"))
        {
            return true;
        }
    }
    false
}

/// Inspects `dir` to infer the migration layout.
///
/// Detection never follows symlinked subdirectories and falls back cleanly to
/// [`MigrationLayout::Flat`] when no framework-specific structure is present.
fn detect_layout(dir: &Path, framework_hint: Option<FrameworkPreset>) -> Result<MigrationLayout> {
    let entries = read_dir_entries(dir)?;

    let mut has_migration_lock = false;
    let mut has_drizzle_meta = false;
    let mut has_top_level_sql = false;
    let mut has_top_level_up_sql = false;
    let mut has_subdir_migration_sql = false;
    let mut has_subdir_snapshot_json = false;
    let mut has_subdir_up_sql = false;

    for entry in &entries {
        let name = entry.file_name();
        if is_hidden_name(&name) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            if name == "migration_lock.toml" {
                has_migration_lock = true;
            }
            if has_sql_extension(&path) {
                has_top_level_sql = true;
                if is_golang_migrate_up_sql(&path) {
                    has_top_level_up_sql = true;
                }
            }
        } else if meta.file_type().is_dir() {
            if name == "meta" && is_drizzle_meta_dir(&path) {
                has_drizzle_meta = true;
                continue;
            }
            if fs::symlink_metadata(path.join("migration.sql"))
                .is_ok_and(|m| m.file_type().is_file())
            {
                has_subdir_migration_sql = true;
                if fs::symlink_metadata(path.join("snapshot.json"))
                    .is_ok_and(|m| m.file_type().is_file())
                {
                    has_subdir_snapshot_json = true;
                }
            }
            if fs::symlink_metadata(path.join("up.sql")).is_ok_and(|m| m.file_type().is_file()) {
                has_subdir_up_sql = true;
            }
        }
    }

    // Build the set of layouts matching the observed directory structure.
    let mut candidates = Vec::new();
    if has_migration_lock {
        candidates.push(MigrationLayout::Prisma);
    }
    if (has_subdir_migration_sql && has_subdir_snapshot_json) || has_drizzle_meta {
        candidates.push(MigrationLayout::Drizzle);
    }
    if has_subdir_migration_sql
        && !has_subdir_snapshot_json
        && !candidates.contains(&MigrationLayout::Prisma)
    {
        candidates.push(MigrationLayout::Prisma);
    }
    if has_subdir_up_sql {
        candidates.push(MigrationLayout::Diesel);
    }
    if has_top_level_up_sql {
        candidates.push(MigrationLayout::GolangMigrate);
    }

    let hint_layout = framework_hint.and_then(MigrationLayout::from_framework);
    if (candidates.is_empty() || hint_layout == Some(MigrationLayout::Flyway))
        && probe_flyway_files(dir, 0)
    {
        candidates.push(MigrationLayout::Flyway);
    }

    // If a framework hint matches one of the detected layouts (or a compatible
    // markerless structure), prefer it.
    if let Some(hint_layout) = hint_layout {
        if candidates.contains(&hint_layout) {
            return Ok(hint_layout);
        }
        if hint_layout == MigrationLayout::Drizzle
            && ((has_subdir_migration_sql && !has_migration_lock)
                || (has_top_level_sql && candidates.is_empty()))
        {
            return Ok(MigrationLayout::Drizzle);
        }
        if hint_layout == MigrationLayout::Supabase && has_top_level_sql && candidates.is_empty() {
            return Ok(MigrationLayout::Supabase);
        }
    }

    if let Some(&first) = candidates.first() {
        return Ok(first);
    }

    Ok(MigrationLayout::Flat)
}

/// Returns `true` if `dir` (or any readable non-hidden, non-symlink subdirectory
/// within [`MAX_RECURSION_DEPTH`]) contains at least one Flyway-named `.sql` file
/// (`V*__*.sql`, `R__*.sql`, `U*__*.sql`, or `B*__*.sql`).
fn probe_flyway_files(dir: &Path, depth: usize) -> bool {
    if depth > MAX_RECURSION_DEPTH {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if is_hidden_name(&name) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            if probe_flyway_files(&path, depth + 1) {
                return true;
            }
        } else if meta.file_type().is_file()
            && has_sql_extension(&path)
            && let Some(file_name) = name.to_str()
            && matches!(
                parse_flyway_filename(file_name),
                Some(
                    FlywayKind::Versioned { .. }
                        | FlywayKind::Repeatable { .. }
                        | FlywayKind::Undo
                        | FlywayKind::Baseline
                )
            )
        {
            return true;
        }
    }
    false
}

/// Collects top-level non-hidden `.sql` files sorted lexicographically by filename.
///
/// Symlinks with a `.sql` extension are returned so the caller's path validator
/// rejects them explicitly rather than silently skipping them.
fn collect_flat_sql(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
    for entry in read_dir_entries(dir)? {
        let name = entry.file_name();
        if is_hidden_name(&name) {
            continue;
        }
        let path = entry.path();
        if !has_sql_extension(&path) {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect entry: {}", crate::display_path(&path)))?;
        if meta.file_type().is_dir() {
            continue;
        }
        entries.push((name, path));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(entries.into_iter().map(|(_, path)| path).collect())
}

/// Collects top-level non-hidden golang-migrate `*.up.sql` files sorted
/// lexicographically by filename, skipping `*.down.sql` rollback scripts.
fn collect_golang_migrate(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
    for entry in read_dir_entries(dir)? {
        let name = entry.file_name();
        if is_hidden_name(&name) {
            continue;
        }
        let path = entry.path();
        if !is_golang_migrate_up_sql(&path) {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect entry: {}", crate::display_path(&path)))?;
        if meta.file_type().is_dir() {
            continue;
        }
        entries.push((name, path));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(entries.into_iter().map(|(_, path)| path).collect())
}

fn is_section_directive(trimmed: &str, directive: &str) -> bool {
    debug_assert!(directive.is_ascii());
    let bytes = trimmed.as_bytes();
    if bytes.len() < directive.len()
        || !bytes[..directive.len()].eq_ignore_ascii_case(directive.as_bytes())
    {
        return false;
    }
    trimmed[directive.len()..]
        .chars()
        .next()
        .is_none_or(char::is_whitespace)
}

/// Strips a leading UTF-8 BOM and omits Goose (`-- +goose Down`) or dbmate
/// (`-- migrate:down`) rollback sections while preserving line numbers of the
/// forward (`Up`) migration.
pub fn extract_up_migration_sql(sql: &str) -> String {
    let sql = sql.strip_prefix('\u{feff}').unwrap_or(sql);
    let has_down_marker = sql.lines().any(|line| {
        let trimmed = line.trim_start();
        is_section_directive(trimmed, "-- +goose down")
            || is_section_directive(trimmed, "-- migrate:down")
    });
    if !has_down_marker {
        return sql.to_owned();
    }

    let mut out = String::with_capacity(sql.len());
    let mut in_down = false;
    for segment in sql.split_inclusive('\n') {
        let (line_body, line_ending) = if let Some(stripped) = segment.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = segment.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (segment, "")
        };
        let trimmed = line_body.trim_start();
        if is_section_directive(trimmed, "-- +goose down")
            || is_section_directive(trimmed, "-- migrate:down")
        {
            in_down = true;
            out.push_str(line_ending);
        } else if is_section_directive(trimmed, "-- +goose up")
            || is_section_directive(trimmed, "-- migrate:up")
        {
            in_down = false;
            out.push_str(segment);
        } else if in_down {
            out.push_str(line_ending);
        } else {
            out.push_str(segment);
        }
    }
    out
}

/// Collects `<subdir>/<target_file>` from immediate non-hidden subdirectories,
/// sorted lexicographically by subdirectory name.
fn collect_named_subdir_file(dir: &Path, target_file: &str) -> Result<Vec<PathBuf>> {
    let mut subdirs: Vec<(OsString, PathBuf)> = Vec::new();
    for entry in read_dir_entries(dir)? {
        let name = entry.file_name();
        if is_hidden_name(&name) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect entry: {}", crate::display_path(&path)))?;
        if meta.file_type().is_symlink() {
            if is_disallowed_symlink(&path) {
                anyhow::bail!(
                    "Refusing to traverse symlink migration path: {}",
                    crate::display_path(&path)
                );
            }
            continue;
        }
        if meta.file_type().is_dir() {
            subdirs.push((name, path));
        }
    }
    subdirs.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut paths = Vec::new();
    for (_, subdir) in subdirs {
        let candidate = subdir.join(target_file);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => paths.push(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed to inspect entry: {}",
                        crate::display_path(&candidate)
                    )
                });
            }
        }
    }
    Ok(paths)
}

/// Collects Drizzle Kit migrations, supporting both v0.x flat `*.sql` files
/// and v1.x `<timestamp>_<name>/migration.sql` folders while ignoring `meta/`.
fn collect_drizzle(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut items: Vec<(OsString, PathBuf)> = Vec::new();
    for entry in read_dir_entries(dir)? {
        let name = entry.file_name();
        if is_hidden_name(&name) || name == "meta" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect entry: {}", crate::display_path(&path)))?;
        if meta.file_type().is_symlink() {
            if has_sql_extension(&path) {
                items.push((name, path));
                continue;
            }
            if is_disallowed_symlink(&path) {
                anyhow::bail!(
                    "Refusing to traverse symlink migration path: {}",
                    crate::display_path(&path)
                );
            }
            continue;
        }
        if meta.file_type().is_file() && has_sql_extension(&path) {
            items.push((name, path));
        } else if meta.file_type().is_dir() {
            let candidate = path.join("migration.sql");
            match fs::symlink_metadata(&candidate) {
                Ok(_) => items.push((name, candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "Failed to inspect entry: {}",
                            crate::display_path(&candidate)
                        )
                    });
                }
            }
        }
    }
    items.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(items.into_iter().map(|(_, path)| path).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlywayKind {
    Versioned {
        /// Leading-zero-stripped numeric segments (`""` represents zero) for
        /// arbitrary-precision integer comparison without overflow.
        segments: Vec<String>,
        raw_version: String,
        description: String,
    },
    Repeatable {
        description: String,
    },
    Undo,
    Baseline,
}

/// Parses a Flyway SQL filename (`V<ver>__<desc>.sql`, `R__<desc>.sql`,
/// `U<ver>__<desc>.sql`, `B<ver>__<desc>.sql`).
fn parse_flyway_filename(file_name: &str) -> Option<FlywayKind> {
    let dot_idx = file_name.rfind('.')?;
    if !file_name[dot_idx + 1..].eq_ignore_ascii_case("sql") {
        return None;
    }
    let stem = &file_name[..dot_idx];
    let (prefix_and_ver, description) = stem.split_once("__")?;
    if description.is_empty() {
        return None;
    }

    if prefix_and_ver == "R" {
        return Some(FlywayKind::Repeatable {
            description: description.replace('_', " "),
        });
    }

    let mut chars = prefix_and_ver.chars();
    let prefix = chars.next()?;
    let ver_str = chars.as_str();
    let segments = parse_flyway_version(ver_str)?;

    match prefix {
        'V' => Some(FlywayKind::Versioned {
            segments,
            raw_version: ver_str.to_string(),
            description: description.to_string(),
        }),
        'U' => Some(FlywayKind::Undo),
        'B' => Some(FlywayKind::Baseline),
        _ => None,
    }
}

/// Parses a Flyway version string whose numeric parts are separated by `.` or `_`.
///
/// Each segment is normalized by stripping leading `'0'` digits (`""` denotes zero)
/// so arbitrarily large numeric timestamps compare accurately without integer overflow.
fn parse_flyway_version(ver: &str) -> Option<Vec<String>> {
    if ver.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    for part in ver.split(['.', '_']) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        segments.push(part.trim_start_matches('0').to_string());
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments)
    }
}

fn compare_flyway_versions(a: &[String], b: &[String]) -> Ordering {
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = a.get(i).map(String::as_str).unwrap_or("");
        let bv = b.get(i).map(String::as_str).unwrap_or("");
        match (av.len(), av).cmp(&(bv.len(), bv)) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    Ordering::Equal
}

struct FlywayVersionedEntry {
    segments: Vec<String>,
    raw_version: String,
    description: String,
    path: PathBuf,
}

struct FlywayRepeatableEntry {
    description: String,
    path: PathBuf,
}

/// Recursively collects Flyway versioned (`V*__*.sql`) and repeatable (`R__*.sql`)
/// migrations, excluding undo (`U*__*.sql`) and baseline (`B*__*.sql`) scripts.
///
/// Rejects duplicate version numbers (including numerically equivalent versions
/// such as `V01` and `V1.0`), matching Flyway's runtime invariant.
fn sort_flyway_versioned(versioned: &mut [FlywayVersionedEntry]) -> Result<()> {
    versioned.sort_by(|a, b| {
        compare_flyway_versions(&a.segments, &b.segments)
            .then_with(|| a.raw_version.cmp(&b.raw_version))
            .then_with(|| a.description.cmp(&b.description))
            .then_with(|| a.path.cmp(&b.path))
    });

    for pair in versioned.windows(2) {
        if compare_flyway_versions(&pair[0].segments, &pair[1].segments) == Ordering::Equal {
            if pair[0].raw_version == pair[1].raw_version {
                anyhow::bail!(
                    "Duplicate Flyway migration version {} found in {} and {}",
                    pair[0].raw_version,
                    crate::display_path(&pair[0].path),
                    crate::display_path(&pair[1].path)
                );
            }
            anyhow::bail!(
                "Duplicate Flyway migration version ({} vs {}) found in {} and {}",
                pair[0].raw_version,
                pair[1].raw_version,
                crate::display_path(&pair[0].path),
                crate::display_path(&pair[1].path)
            );
        }
    }
    Ok(())
}

fn sort_flyway_repeatable(repeatable: &mut [FlywayRepeatableEntry]) {
    repeatable.sort_by(|a, b| {
        a.description
            .cmp(&b.description)
            .then_with(|| a.path.cmp(&b.path))
    });
}

/// Deduplicates and orders an explicit file list (such as `--file-list-nul`).
///
/// Reuses Flyway version-aware ordering (`V<ver>__<desc>.sql` by numeric version,
/// followed by `R__<desc>.sql` by description) whenever Flyway-named files are
/// present, and sorts any remaining non-Flyway paths lexicographically.
fn dedup_path_key(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        if !matches!(component, std::path::Component::CurDir) {
            normalized.push(component.as_os_str());
        }
    }
    normalized
}

pub fn order_file_list(mut paths: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    paths.sort();
    let mut seen_keys = std::collections::HashSet::with_capacity(paths.len());
    paths.retain(|path| seen_keys.insert(dedup_path_key(path)));

    let mut versioned = Vec::new();
    let mut repeatable = Vec::new();
    let mut other = Vec::new();

    for path in paths {
        if is_golang_migrate_down_sql(&path) || is_diesel_down_sql(&path) {
            continue;
        }
        let flyway_kind = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(parse_flyway_filename);
        match flyway_kind {
            Some(FlywayKind::Versioned {
                segments,
                raw_version,
                description,
            }) => versioned.push(FlywayVersionedEntry {
                segments,
                raw_version,
                description,
                path,
            }),
            Some(FlywayKind::Repeatable { description }) => {
                repeatable.push(FlywayRepeatableEntry { description, path });
            }
            Some(FlywayKind::Undo | FlywayKind::Baseline) => {}
            None => other.push(path),
        }
    }

    if versioned.is_empty() && repeatable.is_empty() {
        return Ok(other);
    }

    sort_flyway_versioned(&mut versioned)?;
    sort_flyway_repeatable(&mut repeatable);

    let mut ordered = Vec::with_capacity(versioned.len() + repeatable.len() + other.len());
    ordered.extend(versioned.into_iter().map(|e| e.path));
    ordered.extend(repeatable.into_iter().map(|e| e.path));
    ordered.extend(other);
    Ok(ordered)
}

fn collect_flyway(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut versioned = Vec::new();
    let mut repeatable = Vec::new();
    walk_flyway_dir(dir, 0, &mut versioned, &mut repeatable)?;

    sort_flyway_versioned(&mut versioned)?;
    sort_flyway_repeatable(&mut repeatable);

    let mut paths = Vec::with_capacity(versioned.len() + repeatable.len());
    paths.extend(versioned.into_iter().map(|e| e.path));
    paths.extend(repeatable.into_iter().map(|e| e.path));
    Ok(paths)
}

fn walk_flyway_dir(
    dir: &Path,
    depth: usize,
    versioned: &mut Vec<FlywayVersionedEntry>,
    repeatable: &mut Vec<FlywayRepeatableEntry>,
) -> Result<()> {
    if depth > MAX_RECURSION_DEPTH {
        anyhow::bail!(
            "Migration directory nesting exceeds maximum depth ({MAX_RECURSION_DEPTH}): {}",
            crate::display_path(dir)
        );
    }

    let mut entries = read_dir_entries(dir)?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        if is_hidden_name(&name) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect entry: {}", crate::display_path(&path)))?;
        if meta.file_type().is_symlink() {
            if is_disallowed_symlink(&path) {
                anyhow::bail!(
                    "Refusing to traverse symlink migration path: {}",
                    crate::display_path(&path)
                );
            }
            continue;
        }
        if meta.file_type().is_dir() {
            walk_flyway_dir(&path, depth + 1, versioned, repeatable)?;
        } else if meta.file_type().is_file()
            && has_sql_extension(&path)
            && let Some(file_name) = name.to_str()
        {
            match parse_flyway_filename(file_name) {
                Some(FlywayKind::Versioned {
                    segments,
                    raw_version,
                    description,
                }) => versioned.push(FlywayVersionedEntry {
                    segments,
                    raw_version,
                    description,
                    path,
                }),
                Some(FlywayKind::Repeatable { description }) => {
                    repeatable.push(FlywayRepeatableEntry { description, path });
                }
                Some(FlywayKind::Undo | FlywayKind::Baseline) | None => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_file(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, contents).expect("write file");
    }

    fn no_op_validate(_: &Path) -> Result<()> {
        Ok(())
    }

    #[test]
    fn prisma_auto_and_explicit_discover_nested_migration_sql_in_order() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(
            &root.join("migration_lock.toml"),
            "provider = \"postgresql\"\n",
        );
        write_file(
            &root.join("20250102000000_add_email/migration.sql"),
            "ALTER TABLE users ADD COLUMN email TEXT;",
        );
        write_file(
            &root.join("20250101000000_init/migration.sql"),
            "CREATE TABLE users (id BIGINT PRIMARY KEY);",
        );
        // Ignored non-migration files
        write_file(&root.join("20250101000000_init/notes.txt"), "note");
        write_file(&root.join(".hidden/migration.sql"), "SELECT 1;");

        let auto = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto prisma");
        assert_eq!(auto.effective_layout, MigrationLayout::Prisma);
        assert_eq!(
            auto.paths,
            vec![
                root.join("20250101000000_init/migration.sql"),
                root.join("20250102000000_add_email/migration.sql"),
            ]
        );

        let explicit = discover_dir_migrations(root, MigrationLayout::Prisma, None, no_op_validate)
            .expect("explicit prisma");
        assert_eq!(explicit.paths, auto.paths);
    }

    #[test]
    fn diesel_auto_and_explicit_collect_only_up_sql_and_skip_down_sql() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(
            &root.join("2025-01-02-000001_add_email/up.sql"),
            "ALTER TABLE users ADD COLUMN email TEXT;",
        );
        write_file(
            &root.join("2025-01-02-000001_add_email/down.sql"),
            "ALTER TABLE users DROP COLUMN email;",
        );
        write_file(
            &root.join("2025-01-01-000001_init/up.sql"),
            "CREATE TABLE users (id BIGINT PRIMARY KEY);",
        );
        write_file(
            &root.join("2025-01-01-000001_init/down.sql"),
            "DROP TABLE users;",
        );
        write_file(
            &root.join("2025-01-01-000001_init/metadata.toml"),
            "run_in_transaction = true\n",
        );

        let auto = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto diesel");
        assert_eq!(auto.effective_layout, MigrationLayout::Diesel);
        assert_eq!(
            auto.paths,
            vec![
                root.join("2025-01-01-000001_init/up.sql"),
                root.join("2025-01-02-000001_add_email/up.sql"),
            ]
        );
    }

    #[test]
    fn drizzle_v0_flat_v1_nested_and_mixed_layouts_discover_in_order() {
        // v0.x flat layout with meta/_journal.json
        let temp_v0 = tempfile::tempdir().expect("tempdir");
        let root_v0 = temp_v0.path();
        write_file(&root_v0.join("meta/_journal.json"), "{}");
        write_file(&root_v0.join("meta/ignored.sql"), "DROP TABLE oops;");
        write_file(&root_v0.join("0001_add_email.sql"), "SELECT 2;");
        write_file(&root_v0.join("0000_init.sql"), "SELECT 1;");

        let v0 = discover_dir_migrations(root_v0, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto drizzle v0");
        assert_eq!(v0.effective_layout, MigrationLayout::Drizzle);
        assert_eq!(
            v0.paths,
            vec![
                root_v0.join("0000_init.sql"),
                root_v0.join("0001_add_email.sql"),
            ]
        );

        // v1.x nested layout with snapshot.json + migration.sql
        let temp_v1 = tempfile::tempdir().expect("tempdir");
        let root_v1 = temp_v1.path();
        write_file(&root_v1.join("20250101000000_init/snapshot.json"), "{}");
        write_file(
            &root_v1.join("20250101000000_init/migration.sql"),
            "CREATE TABLE t (id INT);",
        );
        write_file(&root_v1.join("20250102000000_next/snapshot.json"), "{}");
        write_file(
            &root_v1.join("20250102000000_next/migration.sql"),
            "ALTER TABLE t ADD COLUMN x INT;",
        );

        let v1 = discover_dir_migrations(root_v1, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto drizzle v1");
        assert_eq!(v1.effective_layout, MigrationLayout::Drizzle);
        assert_eq!(
            v1.paths,
            vec![
                root_v1.join("20250101000000_init/migration.sql"),
                root_v1.join("20250102000000_next/migration.sql"),
            ]
        );

        // Mixed v0 flat + v1 nested (upgraded project)
        let temp_mixed = tempfile::tempdir().expect("tempdir");
        let root_mixed = temp_mixed.path();
        write_file(&root_mixed.join("meta/_journal.json"), "{}");
        write_file(&root_mixed.join("0000_init.sql"), "SELECT 1;");
        write_file(&root_mixed.join("20250101_next/snapshot.json"), "{}");
        write_file(&root_mixed.join("20250101_next/migration.sql"), "SELECT 2;");

        let mixed =
            discover_dir_migrations(root_mixed, MigrationLayout::Auto, None, no_op_validate)
                .expect("auto drizzle mixed");
        assert_eq!(mixed.effective_layout, MigrationLayout::Drizzle);
        assert_eq!(
            mixed.paths,
            vec![
                root_mixed.join("0000_init.sql"),
                root_mixed.join("20250101_next/migration.sql"),
            ]
        );
    }

    #[test]
    fn framework_hints_resolve_drizzle_custom_metaless_and_ambiguous_dirs() {
        // Drizzle v1 custom-only dir (*/migration.sql without snapshot.json) + drizzle hint
        let temp_custom = tempfile::tempdir().expect("tempdir");
        let root_custom = temp_custom.path();
        write_file(&root_custom.join("0000_legacy.sql"), "SELECT 1;");
        write_file(
            &root_custom.join("20250101_custom/migration.sql"),
            "SELECT 2;",
        );

        let drizzle_custom = discover_dir_migrations(
            root_custom,
            MigrationLayout::Auto,
            Some(FrameworkPreset::Drizzle),
            no_op_validate,
        )
        .expect("drizzle hint on custom v1 dir");
        assert_eq!(drizzle_custom.effective_layout, MigrationLayout::Drizzle);
        assert_eq!(
            drizzle_custom.paths,
            vec![
                root_custom.join("0000_legacy.sql"),
                root_custom.join("20250101_custom/migration.sql"),
            ]
        );

        // Drizzle v0 meta-less dir + drizzle hint
        let temp_v0 = tempfile::tempdir().expect("tempdir");
        let root_v0 = temp_v0.path();
        write_file(&root_v0.join("0000_init.sql"), "SELECT 1;");
        let drizzle_v0 = discover_dir_migrations(
            root_v0,
            MigrationLayout::Auto,
            Some(FrameworkPreset::Drizzle),
            no_op_validate,
        )
        .expect("drizzle hint on meta-less v0 dir");
        assert_eq!(drizzle_v0.effective_layout, MigrationLayout::Drizzle);

        // Prisma migration_lock.toml wins over stray snapshot.json when no hint is given
        let temp_prisma = tempfile::tempdir().expect("tempdir");
        let root_prisma = temp_prisma.path();
        write_file(
            &root_prisma.join("migration_lock.toml"),
            "provider = \"postgresql\"\n",
        );
        write_file(
            &root_prisma.join("20250101_init/migration.sql"),
            "SELECT 1;",
        );
        write_file(&root_prisma.join("20250101_init/snapshot.json"), "{}");
        let prisma_lock =
            discover_dir_migrations(root_prisma, MigrationLayout::Auto, None, no_op_validate)
                .expect("migration_lock.toml prioritizes prisma");
        assert_eq!(prisma_lock.effective_layout, MigrationLayout::Prisma);

        // Ambiguous dir with both migration.sql and up.sql honors Diesel hint
        let temp_amb = tempfile::tempdir().expect("tempdir");
        let root_amb = temp_amb.path();
        write_file(&root_amb.join("01_init/migration.sql"), "SELECT 1;");
        write_file(&root_amb.join("01_init/up.sql"), "SELECT 2;");
        let diesel_hint = discover_dir_migrations(
            root_amb,
            MigrationLayout::Auto,
            Some(FrameworkPreset::Diesel),
            no_op_validate,
        )
        .expect("diesel hint tiebreaks ambiguous dir");
        assert_eq!(diesel_hint.effective_layout, MigrationLayout::Diesel);
        assert_eq!(diesel_hint.paths, vec![root_amb.join("01_init/up.sql")]);
    }

    #[test]
    fn flyway_orders_versions_numerically_runs_repeatables_last_and_excludes_undo() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(&root.join("V10__tenth.sql"), "SELECT 10;");
        write_file(&root.join("V2__second.sql"), "SELECT 2;");
        write_file(&root.join("V1_2__one_two.sql"), "SELECT 12;");
        write_file(&root.join("sub/V1.10__one_ten.sql"), "SELECT 110;");
        write_file(&root.join("V1__init.sql"), "SELECT 1;");
        write_file(
            &root.join("V10000000000000000000000000000000000000001__arbitrary_precision.sql"),
            "SELECT 999;",
        );
        write_file(&root.join("U10__undo_tenth.sql"), "DROP TABLE tenth;");
        write_file(&root.join("B1__baseline.sql"), "SELECT 0;");
        write_file(&root.join("repeatable/R__z_views.sql"), "SELECT 99;");
        write_file(&root.join("R__a_views.sql"), "SELECT 98;");
        write_file(&root.join("helper_not_flyway.sql"), "SELECT 42;");

        let auto = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto flyway");
        assert_eq!(auto.effective_layout, MigrationLayout::Flyway);
        assert_eq!(
            auto.paths,
            vec![
                root.join("V1__init.sql"),
                root.join("V1_2__one_two.sql"),
                root.join("sub/V1.10__one_ten.sql"),
                root.join("V2__second.sql"),
                root.join("V10__tenth.sql"),
                root.join("V10000000000000000000000000000000000000001__arbitrary_precision.sql"),
                root.join("R__a_views.sql"),
                root.join("repeatable/R__z_views.sql"),
            ]
        );
    }

    #[test]
    fn flyway_rejects_duplicate_versions_baseline_only_and_excessive_depth() {
        // Numerically equivalent duplicate versions (V01 vs V1.0)
        let temp_dup = tempfile::tempdir().expect("tempdir");
        let root_dup = temp_dup.path();
        write_file(&root_dup.join("V01__first.sql"), "SELECT 1;");
        write_file(&root_dup.join("sub/V1.0__second.sql"), "SELECT 2;");

        let err = discover_dir_migrations(root_dup, MigrationLayout::Flyway, None, no_op_validate)
            .expect_err("duplicate flyway versions must error");
        assert!(
            err.to_string()
                .contains("Duplicate Flyway migration version")
        );

        // Baseline-only directory errors cleanly instead of falling back to Flat
        let temp_base = tempfile::tempdir().expect("tempdir");
        let root_base = temp_base.path();
        write_file(&root_base.join("B1__baseline.sql"), "SELECT 0;");
        let err = discover_dir_migrations(root_base, MigrationLayout::Auto, None, no_op_validate)
            .expect_err("baseline-only flyway dir must error");
        assert!(
            err.to_string()
                .contains("No Flyway forward migration files")
        );

        // Excessive nesting depth exceeds MAX_RECURSION_DEPTH
        let temp_deep = tempfile::tempdir().expect("tempdir");
        let mut deep_path = temp_deep.path().to_path_buf();
        for i in 0..=(MAX_RECURSION_DEPTH + 1) {
            deep_path = deep_path.join(format!("d{i}"));
        }
        write_file(&deep_path.join("V1__deep.sql"), "SELECT 1;");
        let err = discover_dir_migrations(
            temp_deep.path(),
            MigrationLayout::Flyway,
            None,
            no_op_validate,
        )
        .expect_err("excessive recursion depth must error");
        assert!(err.to_string().contains("maximum depth"));
    }

    #[test]
    fn supabase_and_flat_skip_hidden_sql_and_accept_uppercase_extension() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(&root.join(".draft.sql"), "DROP TABLE oops;");
        write_file(&root.join("20250102000000_add_col.SQL"), "SELECT 2;");
        write_file(&root.join("20250101000000_init.sql"), "SELECT 1;");

        let flat = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto flat");
        assert_eq!(flat.effective_layout, MigrationLayout::Flat);
        assert_eq!(
            flat.paths,
            vec![
                root.join("20250101000000_init.sql"),
                root.join("20250102000000_add_col.SQL"),
            ]
        );

        let supabase = discover_dir_migrations(
            root,
            MigrationLayout::Auto,
            Some(FrameworkPreset::Supabase),
            no_op_validate,
        )
        .expect("auto with supabase hint");
        assert_eq!(supabase.effective_layout, MigrationLayout::Supabase);
        assert_eq!(supabase.paths, flat.paths);
    }

    #[test]
    fn flyway_dir_with_only_undo_files_errors_cleanly() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(&root.join("U1__undo_init.sql"), "DROP TABLE users;");

        let err = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect_err("undo-only flyway dir should error");
        assert!(
            err.to_string()
                .contains("No Flyway forward migration files")
        );
    }

    #[cfg(unix)]
    #[test]
    fn layouts_refuse_symlinked_roots_subdirs_dangling_links_and_migration_files() {
        let temp = tempfile::tempdir().expect("tempdir");

        // 1. Symlinked root directory
        let real_root = temp.path().join("real_migrations");
        write_file(&real_root.join("001_init.sql"), "SELECT 1;");
        let root_link = temp.path().join("linked_migrations");
        std::os::unix::fs::symlink(&real_root, &root_link).expect("symlink root");
        let err = discover_dir_migrations(&root_link, MigrationLayout::Auto, None, no_op_validate)
            .expect_err("symlinked root dir must be rejected");
        assert!(err.to_string().contains("symlink"));

        // 2. Symlinked subdirectory
        let prisma_root = temp.path().join("prisma_migrations");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&prisma_root).expect("mkdir prisma_root");
        write_file(&outside.join("migration.sql"), "SELECT 1;");
        std::os::unix::fs::symlink(&outside, prisma_root.join("20250101_link")).expect("symlink");
        let err =
            discover_dir_migrations(&prisma_root, MigrationLayout::Prisma, None, no_op_validate)
                .expect_err("symlinked subdir must be rejected");
        assert!(err.to_string().contains("symlink"));

        // 3. Broken/dangling symlink inside directory
        let broken_root = temp.path().join("broken_migrations");
        fs::create_dir_all(&broken_root).expect("mkdir broken_root");
        std::os::unix::fs::symlink(
            temp.path().join("does_not_exist"),
            broken_root.join("20250101_broken"),
        )
        .expect("broken symlink");
        let err =
            discover_dir_migrations(&broken_root, MigrationLayout::Diesel, None, no_op_validate)
                .expect_err("broken symlink must be rejected");
        assert!(err.to_string().contains("symlink"));

        // 4. Symlinked <subdir>/migration.sql is surfaced to validate_file and rejected
        let file_link_root = temp.path().join("file_link_migrations");
        let subdir = file_link_root.join("20250101_init");
        fs::create_dir_all(&subdir).expect("mkdir subdir");
        let outside_sql = temp.path().join("outside.sql");
        write_file(&outside_sql, "SELECT 1;");
        std::os::unix::fs::symlink(&outside_sql, subdir.join("migration.sql"))
            .expect("symlink migration.sql");
        let err = discover_dir_migrations(&file_link_root, MigrationLayout::Prisma, None, |path| {
            if fs::symlink_metadata(path)?.file_type().is_symlink() {
                anyhow::bail!("symlink file rejected");
            }
            Ok(())
        })
        .expect_err("symlinked migration.sql must be rejected by validator");
        assert!(err.to_string().contains("symlink file rejected"));
    }

    #[test]
    fn flyway_repeatable_sorts_underscores_as_spaces_like_flyway() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(&root.join("R__a-view.sql"), "SELECT 1;");
        write_file(&root.join("R__a_view.sql"), "SELECT 1;");
        let discovered =
            discover_dir_migrations(root, MigrationLayout::Flyway, None, no_op_validate).unwrap();
        let names: Vec<String> = discovered
            .paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        // Flyway replaces '_' with ' ' before comparing descriptions: "a view" < "a-view".
        assert_eq!(names, vec!["R__a_view.sql", "R__a-view.sql"]);
    }

    #[cfg(unix)]
    #[test]
    fn named_subdir_and_drizzle_propagate_permission_errors() {
        use std::os::unix::fs::PermissionsExt;
        for (layout, subfile) in [
            (MigrationLayout::Prisma, "migration.sql"),
            (MigrationLayout::Drizzle, "migration.sql"),
        ] {
            let temp = tempfile::tempdir().expect("tempdir");
            let root = temp.path();
            let good = root.join("0001_good");
            let blocked = root.join("0002_blocked");
            write_file(&good.join(subfile), "SELECT 1;");
            write_file(&blocked.join(subfile), "SELECT 1;");
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::symlink_metadata(blocked.join(subfile)).is_ok() {
                // Mode 0o000 does not restrict this process (for example, root).
                fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755)).unwrap();
                continue;
            }
            let result = discover_dir_migrations(root, layout, None, no_op_validate);
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                result.is_err(),
                "expected permission error for {layout:?}, got {result:?}"
            );
        }
    }

    #[test]
    fn order_file_list_uses_flyway_version_order_and_deduplicates() {
        let input = vec![
            PathBuf::from("migrations/R__views.sql"),
            PathBuf::from("migrations/V10__alter_events.sql"),
            PathBuf::from("migrations/V2__create_events.sql"),
            PathBuf::from("migrations/V2__create_events.sql"),
            PathBuf::from("migrations/V1.2__seed.sql"),
            PathBuf::from("migrations/V1.10__more_seed.sql"),
        ];
        let ordered = order_file_list(input).expect("flyway file list should order cleanly");
        assert_eq!(
            ordered,
            vec![
                PathBuf::from("migrations/V1.2__seed.sql"),
                PathBuf::from("migrations/V1.10__more_seed.sql"),
                PathBuf::from("migrations/V2__create_events.sql"),
                PathBuf::from("migrations/V10__alter_events.sql"),
                PathBuf::from("migrations/R__views.sql"),
            ]
        );

        // Distinct files with numerically equivalent versions must still be rejected.
        let dup_err = order_file_list(vec![
            PathBuf::from("migrations/V01__a.sql"),
            PathBuf::from("migrations/V1.0__b.sql"),
        ])
        .expect_err("duplicate Flyway versions must be rejected");
        assert!(
            dup_err
                .to_string()
                .contains("Duplicate Flyway migration version")
        );

        // Non-Flyway paths keep deterministic lexicographical ordering.
        let flat = order_file_list(vec![
            PathBuf::from("migrations/002_second.sql"),
            PathBuf::from("migrations/001_first.sql"),
            PathBuf::from("migrations/001_first.sql"),
        ])
        .expect("flat file list should order cleanly");
        assert_eq!(
            flat,
            vec![
                PathBuf::from("migrations/001_first.sql"),
                PathBuf::from("migrations/002_second.sql"),
            ]
        );
    }

    #[test]
    fn golang_migrate_auto_and_explicit_collect_only_up_sql_and_skip_down_sql() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        write_file(
            &root.join("000001_init.up.sql"),
            "CREATE TABLE users (id BIGINT PRIMARY KEY);",
        );
        write_file(&root.join("000001_init.down.sql"), "DROP TABLE users;");
        write_file(
            &root.join("000002_add_email.up.sql"),
            "ALTER TABLE users ADD COLUMN email TEXT;",
        );
        write_file(
            &root.join("000002_add_email.down.sql"),
            "ALTER TABLE users DROP COLUMN email;",
        );

        let auto = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect("auto golang-migrate");
        assert_eq!(auto.effective_layout, MigrationLayout::GolangMigrate);
        assert_eq!(
            auto.paths,
            vec![
                root.join("000001_init.up.sql"),
                root.join("000002_add_email.up.sql"),
            ]
        );

        let explicit =
            discover_dir_migrations(root, MigrationLayout::GolangMigrate, None, no_op_validate)
                .expect("explicit golang-migrate");
        assert_eq!(explicit.paths, auto.paths);
    }

    #[test]
    fn order_file_list_excludes_undo_baseline_down_and_deduplicates_normalized_paths() {
        let input = vec![
            PathBuf::from("./migrations/V2__add_col.sql"),
            PathBuf::from("migrations/V2__add_col.sql"),
            PathBuf::from("migrations/V1__init.sql"),
            PathBuf::from("migrations/U1__init.sql"),
            PathBuf::from("migrations/B1__baseline.sql"),
            PathBuf::from("migrations/001_init.down.sql"),
            PathBuf::from("migrations/2025-01-01-000001_init/down.sql"),
            PathBuf::from("migrations/2025-01-02-000001_add/DOWN.SQL"),
        ];
        let ordered = order_file_list(input).expect("file list should order cleanly");
        assert_eq!(
            ordered,
            vec![
                PathBuf::from("migrations/V1__init.sql"),
                PathBuf::from("./migrations/V2__add_col.sql"),
            ]
        );
    }

    #[test]
    fn extract_up_migration_sql_strips_bom_and_down_sections_preserving_lines() {
        let goose =
            "\u{feff}-- +goose Up\nCREATE TABLE a (id INT);\n-- +goose Down\nDROP TABLE a;\n";
        let goose_up = extract_up_migration_sql(goose);
        assert_eq!(goose_up, "-- +goose Up\nCREATE TABLE a (id INT);\n\n\n");

        let dbmate = "-- migrate:up\nCREATE TABLE b (id INT);\n-- migrate:down\nDROP TABLE b;";
        let dbmate_up = extract_up_migration_sql(dbmate);
        assert_eq!(dbmate_up, "-- migrate:up\nCREATE TABLE b (id INT);\n\n");

        // Multi-byte UTF-8 characters straddling directive/suffix byte offsets must not panic.
        assert!(!is_golang_migrate_up_sql(Path::new("éé.sql")));
        assert!(!is_golang_migrate_down_sql(Path::new("éé.sql")));
        let multibyte = "-- +goose dowé\nCREATE TABLE c (id INT);\n";
        assert_eq!(extract_up_migration_sql(multibyte), multibyte);
    }

    #[test]
    fn detect_layout_ignores_directory_named_migration_sql() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        fs::create_dir_all(root.join("001_dir/migration.sql")).expect("create dir");
        write_file(&root.join("001_flat.sql"), "SELECT 1;");

        let auto = discover_dir_migrations(root, MigrationLayout::Auto, None, no_op_validate)
            .expect("flat fallback");
        assert_eq!(auto.effective_layout, MigrationLayout::Flat);
        assert_eq!(auto.paths, vec![root.join("001_flat.sql")]);
    }
}
