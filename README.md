<p align="center">
  <img src="docs/logo.svg" width="120" alt="safe-migrate logo">
</p>

<h1 align="center">safe-migrate</h1>

<p align="center">
  <a href="https://github.com/dsecurity49/safe-migrate/actions/workflows/ci.yml"><img src="https://github.com/dsecurity49/safe-migrate/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://crates.io/crates/safe-migrate"><img src="https://img.shields.io/crates/v/safe-migrate.svg" alt="crates.io version"></a>
  <a href="https://docs.rs/safe-migrate"><img src="https://docs.rs/safe-migrate/badge.svg" alt="docs.rs"></a>
</p>

safe-migrate catches dangerous PostgreSQL migrations before they reach production.
It parses your `.sql` files, simulates schema changes step by step—either instantly with `--no-cache` or against a read-only snapshot of your database—and reports what will lock, break, or fail without ever running your migration SQL.

Supports **PostgreSQL 14–18**.

## Install

Run immediately with Node.js (zero build, prebuilt native binary):

```bash
npx safe-migrate lint --no-cache --file migrations/20261126_add_index.sql
```

With Homebrew (macOS & Linux):

```bash
brew install dsecurity49/tap/safe-migrate
```

With Rust 1.99 or newer:

```bash
cargo install safe-migrate --locked
```

Or download a checksum-verified binary from [GitHub Releases](https://github.com/dsecurity49/safe-migrate/releases):

```bash
VERSION='v0.16.0'
curl -fsSL "https://raw.githubusercontent.com/dsecurity49/safe-migrate/${VERSION}/install.sh" |
  bash -s -- --version "${VERSION}"
```

## Quick start

### Option 1: Instant lint (no database required)

Lint a single migration or a full migration directory immediately—no `DATABASE_URL` needed:

```bash
safe-migrate lint --no-cache --file migrations/20261126_add_index.sql
safe-migrate lint-chain --no-cache --dir migrations/
```

`lint-chain --dir` automatically detects **Prisma**, **Diesel**, **Drizzle**, **Supabase**, **Flyway**, and flat SQL directories (excluding rollback files such as `down.sql` and `U*__*.sql`). Pass `--framework <name>` (e.g. `prisma`, `drizzle`, `flyway`) to match your runner's implicit transaction behavior.

### Option 2: Full catalog accuracy (with a read-only snapshot)

1. **Sync a read-only snapshot** of your database catalog (supports localhost, Unix sockets, SSH tunnels, and remote TLS):
   ```bash
   export DATABASE_URL='postgres://readonly_user@localhost:5432/app'
   safe-migrate sync
   ```
2. **Lint offline against your real table sizes, indexes, constraints, views, and roles**:
   ```bash
   safe-migrate lint --file migrations/20261126_add_index.sql
   safe-migrate lint-chain --dir migrations/
   ```

> **Try it offline in 30 seconds:** this repo ships a pre-synced sample snapshot and three example migrations in [`examples/demo/`](examples/demo/README.md):
> ```bash
> safe-migrate cache inspect --cache examples/demo/.safe-migrate.cache
> safe-migrate lint --cache examples/demo/.safe-migrate.cache --config examples/demo/safe-migrate.toml --file examples/demo/002_blocking_index.sql
> ```

When safe-migrate finds a problem, it tells you what breaks, why, and how to fix it:

```text
[HALT] Require concurrent index (require-concurrent-index)
  object : index public.orders_user_id_idx
  reason : Synchronous index creation on public.orders
  recipe : Index operations block writes (or both reads and writes) when executed synchronously. Add the CONCURRENTLY keyword.
```

## What it checks

safe-migrate simulates your schema across tables, indexes, constraints, partitions, views, routines, roles, and logical replication:

- **Locks & table rewrites**: blocking index builds, constraint scans, column type rewrites, partition changes, and missing `lock_timeout` / `statement_timeout`.
- **Risky DML**: unbounded or unindexed `UPDATE`/`DELETE` statements on large tables, cascading deletes, and `pg_sleep()` or bulk writes while holding strong locks.
- **Logical replication & CDC**: missing or downgraded replica identities, breaking DDL on published tables, and unsafe publication or subscription changes.
- **Correctness & access control**: destructive drops, schema drift, broken views/triggers/functions, ordering conflicts, transaction-incompatible DDL, and unsafe grants or RLS policies.

Run `safe-migrate rules` to browse all 47 built-in rules and their defaults.

## GitHub Actions

### Tier-0 starter Action (zero secrets, no database)

Add PR migration linting in 5 lines with `no-cache: 'true'`—no `DATABASE_URL` or `SAFE_MIGRATE_CACHE_KEY` required:

```yaml
name: Check migrations
on: [pull_request]
permissions:
  contents: read
jobs:
  safe-migrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - uses: dsecurity49/safe-migrate@v0.16.0
        with:
          path: migrations
          no-cache: 'true'
          changed-only: 'true'
```

### Tier-1 full catalog accuracy (encrypted baseline snapshot)

To keep database credentials out of pull requests while getting exact row counts, index awareness, and dependency checks, a scheduled workflow refreshes an encrypted baseline snapshot (`SAFE_MIGRATE_DATABASE_URL`), and pull requests lint changed migrations offline using only the decryption key (`SAFE_MIGRATE_CACHE_KEY`):

```bash
safe-migrate init github-actions --path migrations --configure-secrets
```

See the [GitHub Action guide](docs/GITHUB_ACTIONS.md) for the full encrypted baseline setup, **Prisma / Drizzle / Supabase / Flyway / Diesel** CI snippets, and all Action inputs/outputs.

## AI coding agent hooks

Catch unsafe AI-generated migrations automatically before they leave your editor.

### Claude Code (`PostToolUse` hook)

Add to `.claude/settings.json` so every `.sql` file written or edited by Claude Code is linted immediately:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "bash -c 'f=$(jq -r \".tool_input.file_path // empty\"); case \"$f\" in *.sql) npx -y safe-migrate lint --no-cache --file \"$f\" ;; esac'"
          }
        ]
      }
    ]
  }
}
```

### Cursor rule (`.cursor/rules/postgres-migrations.mdc`)

```markdown
---
description: Verify PostgreSQL migrations with safe-migrate before finishing
globs: ["**/*.sql"]
---

After creating or editing any PostgreSQL `.sql` migration file, run:

`safe-migrate lint --no-cache --file <path-to-migration.sql>`

Fix all `[HALT]` (exit code 2) findings and review `[WARN]` findings before completing the task.
```

## CLI commands

| Command | Purpose |
| --- | --- |
| `lint --file <path>` | Check one migration file (`--no-cache`, `--framework <name>`, `--json`, `--markdown`, `--report-dir <dir>`). |
| `lint-chain --dir <path>` | Check `.sql` files in order, carrying schema state across files (`--layout auto\|flat\|prisma\|diesel\|drizzle\|supabase\|flyway`, `--no-cache`). |
| `sync` | Refresh `.safe-migrate.cache` from `DATABASE_URL` (`--schemas a,b`, `--encrypted-cache`). |
| `cache inspect` | Inspect cache metadata, PostgreSQL version, and object counts offline. |
| `rules` | List built-in rules (`--rule <id>` for details, `--json` for machine output). |
| `init github-actions --path <dir>` | Generate the two-workflow GitHub Actions setup. |
| `init cache-key` | Generate a 32-byte hex encryption key (`--set-github-secret`). |

### Verdicts and exit codes

| Verdict | Meaning | Exit code |
| --- | --- | --- |
| `HALT` (`Tier1`) | Blocking safety or migration-ordering error | `2` |
| `CAUTIOUS` (`Tier2`) | Review required, or a blocking check lacked baseline data | `0` |
| `SAFE WITH RISK` / `SAFE` (`Tier3`) | Advisory only or clean | `0` |
| Operational error | Syntax, I/O, config, or cache error | `1` |

See the [CLI and report contract](docs/CONTRACT.md) for all flags, TOML keys, JSON schemas, and cache details.

## Configuration

Create a `safe-migrate.toml` in your repo root to customize thresholds, framework presets, rules, or runner behavior:

```toml
schemas = ["public", "auth"]
framework = "prisma"
tier1_threshold_rows = 100000
assume_pg_version = 180000
strict_lock_timeout = false
stale_stats_days = 7

[rules.missing-idempotency]
disabled = true
```

- Set `framework = "prisma"` (also supports `"drizzle"`, `"flyway"`, `"diesel"`, `"sqlx"`, `"goose"`, `"alembic"`, `"rails"`, `"liquibase"`, `"supabase"`, `"golang-migrate"`) or `assume_in_transaction = true` if your migration runner wraps each file in a transaction.
- Set `strict_lock_timeout = true` to escalate missing `lock_timeout` findings to blocking `Tier1` (`HALT`).
- Set `allow_inline_suppressions = true` to permit `-- safe-migrate: ignore(<rule-id>)` comments in SQL (disabled by default so suppressions stay in config review).
- If your runner doesn't configure timeouts, set them at the top of lock-sensitive migrations:
  ```sql
  SET lock_timeout = '5s';
  SET statement_timeout = '15min';
  ```

## Rust library

Embed safe-migrate in Rust tools via `safe_migrate::api`:

```rust,no_run
use safe_migrate::api::{self, Baseline, Config};
use std::path::Path;

let config = Config::load_from_file(Path::new("safe-migrate.toml"))?;
let baseline = Baseline::load_optional(Path::new(".safe-migrate.cache"), &config)?;
let outcome = api::analyze(
    &config,
    "2026-09-05_add_index.sql",
    "CREATE INDEX ...",
    &baseline,
)?;

if outcome.should_halt() {
    eprintln!("{}", outcome.markdown());
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

API docs are on [docs.rs](https://docs.rs/safe-migrate). See [CONTRIBUTING.md](CONTRIBUTING.md) for development and architecture.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
