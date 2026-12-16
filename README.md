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
It parses your `.sql` files, simulates schema changes step by step against a read-only snapshot of your database, and reports what will lock, break, or fail—without ever running your migration SQL.

Supports **PostgreSQL 14–18**.

## Install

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

1. **Sync a read-only snapshot** of your database catalog (supports localhost, Unix sockets, SSH tunnels, and remote TLS):
   ```bash
   export DATABASE_URL='postgres://readonly_user@localhost:5432/app'
   safe-migrate sync
   ```
2. **Lint a single file or a migration directory offline**:
   ```bash
   safe-migrate lint --file migrations/20261126_add_index.sql
   safe-migrate lint-chain --dir migrations/
   ```

When safe-migrate finds a problem, it tells you what breaks, why, and how to fix it:

```text
[HALT] Require concurrent index (require-concurrent-index)
  object : public.users_email_idx (index)
  file   : migrations/20261126_add_index.sql:4:1
  reason : CREATE INDEX on table 'public.users' (250,000 rows) takes a SHARE lock that blocks writes while the index builds.
  recipe : Use CREATE INDEX CONCURRENTLY outside a transaction block.
```

## What it checks

safe-migrate simulates your schema across tables, indexes, constraints, partitions, views, routines, roles, and logical replication:

- **Locks & table rewrites**: blocking index builds, constraint scans, column type rewrites, partition changes, and missing `lock_timeout` / `statement_timeout`.
- **Risky DML**: unbounded or unindexed `UPDATE`/`DELETE` statements on large tables, cascading deletes, and `pg_sleep()` or bulk writes while holding strong locks.
- **Logical replication & CDC**: missing or downgraded replica identities, breaking DDL on published tables, and unsafe publication or subscription changes.
- **Correctness & access control**: destructive drops, schema drift, broken views/triggers/functions, ordering conflicts, transaction-incompatible DDL, and unsafe grants or RLS policies.

Run `safe-migrate rules` to browse all 47 built-in rules and their defaults.

## GitHub Actions

To keep database credentials out of pull requests, a scheduled workflow refreshes an encrypted baseline snapshot (`SAFE_MIGRATE_DATABASE_URL`), and pull requests lint changed migrations offline using only the decryption key (`SAFE_MIGRATE_CACHE_KEY`).

Generate both workflows and upload the secrets with GitHub CLI (after creating a protected `safe-migrate-baseline` environment on your default branch):

```bash
safe-migrate init github-actions --path migrations --configure-secrets
```

Or add the PR check directly:

```yaml
name: Check migrations
on:
  pull_request:
  merge_group:

permissions:
  contents: read
  actions: read

jobs:
  safe-migrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false

      - uses: dsecurity49/safe-migrate@v0.16.0
        with:
          path: migrations
          changed-only: 'true'
        env:
          SAFE_MIGRATE_CACHE_KEY: ${{ secrets.SAFE_MIGRATE_CACHE_KEY }}
```

See the [GitHub Action guide](docs/GITHUB_ACTIONS.md) for the baseline workflow, runner setup, and all Action inputs/outputs.

## CLI commands

| Command | Purpose |
| --- | --- |
| `lint --file <path>` | Check one migration file (`--json`, `--markdown`, `--report-dir <dir>`). |
| `lint-chain --dir <path>` | Check `.sql` files in order, carrying schema state across files. |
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

Create a `safe-migrate.toml` in your repo root to customize thresholds, rules, or runner behavior:

```toml
schemas = ["public", "auth"]
tier1_threshold_rows = 100000
assume_pg_version = 180000
assume_in_transaction = false
stale_stats_days = 7

[rules.missing-idempotency]
disabled = true
```

- Set `assume_in_transaction = true` (or pass `--assume-in-transaction`) if your migration runner automatically wraps each file in a transaction.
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
