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
It parses your `.sql` files, simulates schema changes step by step without running your SQL, and reports what will lock, break, or fail against a read-only **schema cache** (`.safe-migrate.cache`) of your real table sizes, indexes, views, triggers, and replication state. You can also preview it in 10 seconds with `--no-cache` (conservative SQL-only checks, no database required).

Supports **PostgreSQL 14–19**.

```text
 [HALT] Require concurrent index (require-concurrent-index)
   object : index public.orders_user_id_idx
   reason : Synchronous index creation on public.orders
   recipe : Index operations block writes (or both reads and writes) when executed synchronously. Add the CONCURRENTLY keyword.
   sql    : CREATE INDEX orders_user_id_idx
    ON public.orders (user_id);
   also   : [SAFE] lock-risk
   also   : [SAFE] missing-idempotency
```

## Install

Try immediately with Node.js (zero build, prebuilt native binary):

```bash
npx -y safe-migrate lint --no-cache --file migrations/20261126_add_index.sql
```

With Homebrew (macOS & Linux):

```bash
brew install dsecurity49/tap/safe-migrate
```

With Cargo:

```bash
cargo install safe-migrate --locked
```

Or install the latest checksum-verified binary from [GitHub Releases](https://github.com/dsecurity49/safe-migrate/releases):

```bash
curl -fsSL https://raw.githubusercontent.com/dsecurity49/safe-migrate/main/install.sh | sh
```

## Quick start

### Step 1: Preview on your migrations (10 seconds, no database)

Run a quick SQL-only check on a single file or a full migration directory without `DATABASE_URL`:

```bash
safe-migrate lint --no-cache --file migrations/20261126_add_index.sql
safe-migrate lint-chain --no-cache --dir migrations/
```

`--no-cache` runs with **conservative assumptions** and catches syntactic and intra-migration hazards right away, while skipping checks that need real database metadata (table sizes, existing indexes, views/triggers, and replication).

`lint-chain --dir` auto-detects **Prisma**, **Diesel**, **Drizzle**, **Supabase**, **Flyway**, **golang-migrate**, and flat SQL directories (excluding rollback files such as `down.sql`, `*.down.sql`, and `U*__*.sql`). Pass `--framework <name>` to match your runner's implicit transaction behavior.

### Step 2: Sync your schema cache (recommended)

Connect a read-only database user once to build `.safe-migrate.cache` (supports localhost, Unix sockets, SSH tunnels, or remote TLS — your migration SQL is never executed):

```bash
export DATABASE_URL='postgres://readonly_user@localhost:5432/app'
safe-migrate sync
```

Then lint offline against your real schema:

```bash
safe-migrate lint --file migrations/20261126_add_index.sql
safe-migrate lint-chain --dir migrations/
```

### What the schema cache unlocks

| Check category | Preview (`--no-cache`) | Schema cache (recommended) |
| --- | --- | --- |
| Locks, rewrites & transaction-incompatible DDL | Checked with conservative assumptions | Sized against real `reltuples` (fewer false positives on tiny tables, exact severity on large ones) |
| Heavy DML & unindexed scans / FK cascades | Skipped on existing tables | Checks real indexes, FK graphs, and column statistics |
| Views, triggers, functions & schema drift | Intra-migration objects only | Full cross-object dependency graph and drift detection against live catalog |
| Logical replication & CDC | Skipped on existing publications | Verifies `REPLICA IDENTITY`, published columns, and row filters |

### Try the offline demo

Want to see full schema-cache accuracy before connecting your own database? This repo ships a sample schema cache and three example migrations in [`examples/demo/`](examples/demo/README.md) (`--config` disables staleness checks for the bundled sample cache):

```bash
safe-migrate cache inspect --cache examples/demo/.safe-migrate.cache
safe-migrate lint --cache examples/demo/.safe-migrate.cache --config examples/demo/safe-migrate.toml --file examples/demo/002_blocking_index.sql
```

## What it checks

- **Locks & rewrites**: synchronous index builds, full-table constraint scans, rewriting `ALTER COLUMN TYPE`, partition attach/detach locks, and missing `lock_timeout` / `statement_timeout`.
- **Heavy DML**: unbounded or unindexed `UPDATE`/`DELETE` on large tables, cascading deletes, and `pg_sleep()` or bulk writes while holding strong locks.
- **Logical replication & CDC**: missing or downgraded `REPLICA IDENTITY`, breaking DDL on published tables, and unsafe publication or subscription changes.
- **Schema correctness & security**: destructive drops, broken views/triggers/functions, migration ordering conflicts, transaction-incompatible DDL, and unsafe grants or RLS policies.

Run `safe-migrate rules` to browse all 80 built-in rules (61 default-on, 19 opt-in) and their defaults.

## GitHub Actions

### Recommended: Encrypted schema cache (1-command setup)

A scheduled workflow refreshes an encrypted schema cache using `SAFE_MIGRATE_DATABASE_URL`, and pull requests lint changed migrations offline with only the decryption key (`SAFE_MIGRATE_CACHE_KEY`) — keeping database credentials out of PR jobs.

Generate both workflows and configure secrets in one interactive command (requires `gh` CLI):

```bash
safe-migrate init github-actions --path migrations --configure-secrets
```

See the [GitHub Action guide](docs/GITHUB_ACTIONS.md) for the encrypted cache architecture, **Prisma / Drizzle / Supabase / Flyway / Diesel** snippets, and all Action inputs and outputs.

### Starter preview (no database)

Want PR diff annotations running in 30 seconds before setting up secrets? Start with `no-cache: 'true'` (conservative SQL-only checks; skips table sizes, existing indexes, and dependency checks), then switch to `safe-migrate init github-actions` when ready:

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
      - uses: dsecurity49/safe-migrate@v0.18.0 # check GitHub Releases for the latest tag
        with:
          path: migrations
          no-cache: 'true'
          changed-only: 'true'
```

## CLI commands and verdicts

| Command | Purpose |
| --- | --- |
| `lint --file <path>` | Check one migration file (`--no-cache`, `--framework`, `--json`, `--markdown`). |
| `lint-chain --dir <path>` | Check `.sql` files in order, carrying schema state across files. |
| `sync` | Refresh `.safe-migrate.cache` from `DATABASE_URL` (`--encrypted-cache`). |
| `cache inspect` | Inspect cache metadata, PostgreSQL version, and object counts offline. |
| `rules` | List built-in rules (`--rule <id>` for details, `--json` for machine output). |
| `init github-actions --path <dir>` | Generate the two-workflow GitHub Actions setup. |
| `init cache-key` | Generate a 32-byte hex encryption key (`--set-github-secret`). |

| Verdict | Finding label / tier | Meaning | Exit code |
| --- | --- | --- | --- |
| `HALT` | `[HALT]` (`Tier1`) | Blocking safety or migration-ordering error | `2` |
| `CAUTIOUS` | `[WARN]` (`Tier2`) | Review required, or a blocking check lacked cached schema data | `0` |
| `SAFE WITH RISK` | `[SAFE]` (`Tier3`) | Irreversible DDL only (e.g. drops) | `0` |
| `SAFE` | `[SAFE]` (`Tier3`) | Advisory only or clean | `0` |
| Operational error | — | Syntax, I/O, config, or cache error | `1` |

## Configuration

Create a `safe-migrate.toml` in your repo root to customize thresholds, framework presets, timeouts, or rule overrides:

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

See the [CLI and report contract](docs/CONTRACT.md) for all flags, TOML keys (`framework`, `strict_lock_timeout`, `allow_inline_suppressions`), JSON schemas, and cache internals.

## AI coding agent hooks

Catch unsafe AI-generated migrations before they leave your editor. Both snippets below automatically use `.safe-migrate.cache` when present and fall back to conservative SQL-only checks until you run `safe-migrate sync`.

### Claude Code (`PostToolUse` hook)

Add to `.claude/settings.json` to lint every `.sql` file written or edited by Claude Code. Requires `jq`; redirects stdout to stderr (`1>&2`) so Claude Code receives the report on exit code `2`:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "bash -c 'f=$(jq -r \".tool_input.file_path // empty\"); case \"$f\" in *.sql) npx -y safe-migrate lint --file \"$f\" 1>&2 ;; esac'"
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

`safe-migrate lint --file <path-to-migration.sql>`

Fix all `[HALT]` (exit code 2) findings and review `[WARN]` findings before completing the task.
```

## Rust library & contributing

Embed safe-migrate in Rust tools via `safe_migrate::api`. See [docs.rs](https://docs.rs/safe-migrate) for the API reference and [CONTRIBUTING.md](CONTRIBUTING.md) for development and architecture.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
