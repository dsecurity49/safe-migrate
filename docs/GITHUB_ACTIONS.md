# GitHub Action Guide

safe-migrate checks pull-request migrations offline without ever executing your
migration SQL. For full accuracy (estimated row counts, existing indexes,
views/triggers, and replication checks), use the **Recommended: Encrypted schema
cache** setup — one interactive CLI command generates both workflows and
configures secrets. If you want to try PR annotations first without setting up
secrets, start with the **Starter preview (no database)** workflow at the bottom
and upgrade once you're ready.

> **Terminology note:** In GitHub Action inputs, outputs, and workflow names,
> the synced **schema cache** (`.safe-migrate.cache`) is referred to as the
> `baseline`.

## Recommended: Encrypted schema cache

To keep database credentials out of pull requests, the full schema-cache
integration uses two workflows:
1. **Cache refresh (`.github/workflows/safe-migrate-baseline.yml`)**: runs
   in a protected GitHub environment (`safe-migrate-baseline`) with access to
   `SAFE_MIGRATE_DATABASE_URL`, runs `safe-migrate sync` in a read-only
   transaction, encrypts the schema cache with `SAFE_MIGRATE_CACHE_KEY`, and
   saves it to both the GitHub Actions cache (fast path) and a durable encrypted
   artifact fallback.
2. **Pull-request check (`.github/workflows/safe-migrate.yml`)**: runs on
   `pull_request` and `merge_group` with `contents: read`, `actions: read`, and
   only `SAFE_MIGRATE_CACHE_KEY`, restores the encrypted schema cache read-only
   (falling back to the durable encrypted artifact if the LRU cache was
   evicted), lints changed migrations offline, and uploads
   `safe-migrate-reports`.

### Prerequisites

| Requirement | Purpose |
| --- | --- |
| `safe-migrate-baseline` GitHub environment | Protects `SAFE_MIGRATE_DATABASE_URL`. Restrict deployment branches to your default branch (and add required reviewers if you want manual approval before refreshes). |
| Local, socket, tunneled, or TLS PostgreSQL access on the refresh runner | `safe-migrate sync` connects over localhost/Unix socket directly, or to remote hosts over `rustls` TLS when `DATABASE_URL` specifies `sslmode=require`, `verify-ca`, or `verify-full` (with optional `sslrootcert=/path/to/ca.pem` for private CAs). Plaintext remote connections are rejected. |
| GitHub-hosted runner or self-hosted runner `>= 2.327.1` | Supports the Node.js 24 runtime used by the pinned Actions. Linux, macOS, and Windows x64 are supported (`Windows:ARM64` is unsupported). |

### Option A: 1-command setup with GitHub CLI (recommended)

From the repository root, in an **interactive terminal (TTY)** with an existing
relative migrations directory, `origin/HEAD` (or `--branch <name>`), and `gh`
authenticated:

```bash
safe-migrate init github-actions \
  --path migrations \
  --configure-secrets
```

This command:
- checks `gh` authentication and warns if `safe-migrate-baseline` lacks branch
  or reviewer protection;
- prompts for `SAFE_MIGRATE_DATABASE_URL` and uploads it to the
  `safe-migrate-baseline` environment;
- generates a 32-byte `SAFE_MIGRATE_CACHE_KEY` and uploads it as a repository
  secret without printing it;
- writes `.github/workflows/safe-migrate-baseline.yml` and
  `.github/workflows/safe-migrate.yml` atomically (using SHA-pinned Action refs).

### Option B: Manual secret setup

Requires `gh` CLI authenticated for secret upload and an existing relative
`migrations` directory (pass `--branch <name>` if `origin/HEAD` is unset):

```bash
safe-migrate init github-actions --path migrations
gh secret set SAFE_MIGRATE_DATABASE_URL --env safe-migrate-baseline
safe-migrate init cache-key --set-github-secret
```

### Bootstrap the first schema cache

1. Add any required tunnel, TLS CA certificate, or self-hosted `runs-on` label
   to `.github/workflows/safe-migrate-baseline.yml`.
2. Trigger **Refresh safe-migrate baseline** once from the **Actions** tab so
   the encrypted schema cache exists before making the PR check required.

> **Upgrading across cache format versions (e.g. `v0.16.x` V13 → `v0.17.0` V14):**
> `v0.17.0` bumps the cache format to V14 (`SMCACHE15`) and isolates cache keys
> with `enableCrossOsArchive: true`. Update and rebase PR workflows to the new
> Action tag *before* running the refresh workflow (or set an explicit
> versioned `baseline` input such as `baseline: prod-v14` on both workflows) so
> refreshed caches and PR checks stay aligned.

## Framework CI snippets

Set `path` to your framework's migration directory and pass `config` with your
`framework` preset in `safe-migrate.toml` so safe-migrate matches your runner's
transaction behavior:

| Framework | `path` | `safe-migrate.toml` | Notes |
| --- | --- | --- | --- |
| **Prisma** | `prisma/migrations` | `framework = "prisma"` | `changed-only: 'true'` lints added `migration.sql` files and flags edits to applied migrations. |
| **Drizzle** | `drizzle` | `framework = "drizzle"` | Ignores `meta/` snapshots automatically in directory mode; `changed-only: 'true'` inspects only `.sql` files. |
| **Supabase** | `supabase/migrations` | `framework = "supabase"` | Timestamp-ordered SQL files under `supabase/migrations/`. |
| **Flyway** | `db/migration` | `framework = "flyway"` | Repeatable `R__*.sql` files are exempt from the modified-migration check in `changed-only: 'true'`. |
| **Diesel** | `migrations` | `framework = "diesel"` | Use `changed-only: 'false'` (or CLI `--layout diesel`) so `lint-chain --dir` automatically excludes `down.sql` rollback files. |

Example for **Prisma** (requires `safe-migrate.toml` with `framework = "prisma"` on the base branch; falls back to built-in defaults if absent):

```yaml
      - uses: dsecurity49/safe-migrate@v0.17.1
        with:
          path: prisma/migrations
          config: safe-migrate.toml
          config-ref: ${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}
          changed-only: 'true'
        env:
          SAFE_MIGRATE_CACHE_KEY: ${{ secrets.SAFE_MIGRATE_CACHE_KEY }}
```

Example for **Diesel** (directory mode excludes `down.sql` automatically):

```yaml
      - uses: dsecurity49/safe-migrate@v0.17.1
        with:
          path: migrations
          config: safe-migrate.toml
          config-ref: ${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}
        env:
          SAFE_MIGRATE_CACHE_KEY: ${{ secrets.SAFE_MIGRATE_CACHE_KEY }}
```

> To test either snippet before configuring `SAFE_MIGRATE_CACHE_KEY`, omit `env` and add `no-cache: 'true'` temporarily (see **Starter preview** below).

## Workflow examples

> **Note:** Examples below show `@v7` for readability; `safe-migrate init github-actions` writes full 40-character commit SHAs for `actions/checkout` and `actions/upload-artifact`.

### Cache refresh workflow (`.github/workflows/safe-migrate-baseline.yml`)

```yaml
name: Refresh safe-migrate baseline
on:
  workflow_dispatch:
  schedule:
    - cron: '23 3 * * 1,4'

permissions: {}

concurrency:
  group: safe-migrate-baseline
  cancel-in-progress: false

jobs:
  refresh-baseline:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    environment:
      name: safe-migrate-baseline
      deployment: false
    timeout-minutes: 15
    steps:
      # Use localhost/tunnel or a remote DATABASE_URL with sslmode=verify-full.
      - uses: dsecurity49/safe-migrate@v0.17.1
        with:
          sync: 'true'
        env:
          DATABASE_URL: ${{ secrets.SAFE_MIGRATE_DATABASE_URL }}
          SAFE_MIGRATE_CACHE_KEY: ${{ secrets.SAFE_MIGRATE_CACHE_KEY }}
```

### Pull-request analysis workflow (`.github/workflows/safe-migrate.yml`)

```yaml
name: Check migrations
on:
  pull_request:
    branches: [main]
  merge_group:

permissions:
  contents: read
  actions: read

concurrency:
  group: safe-migrate-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  safe-migrate:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false

      - id: analyze
        uses: dsecurity49/safe-migrate@v0.17.1
        with:
          path: migrations
          changed-only: 'true'
        env:
          SAFE_MIGRATE_CACHE_KEY: ${{ secrets.SAFE_MIGRATE_CACHE_KEY }}

      - if: always()
        uses: actions/upload-artifact@v7
        with:
          name: safe-migrate-reports
          path: |
            ${{ steps.analyze.outputs.json-report }}
            ${{ steps.analyze.outputs.markdown-report }}
            ${{ steps.analyze.outputs.diagnostic-log }}
          if-no-files-found: warn
          retention-days: 14
```

## Starter preview (no database)

If you want PR diff annotations running in 30 seconds before setting up
`SAFE_MIGRATE_DATABASE_URL` and `SAFE_MIGRATE_CACHE_KEY`, drop
`.github/workflows/safe-migrate.yml` into your repository with `no-cache: 'true'`:

```yaml
name: Check migrations
on:
  pull_request:
    branches: [main]
  merge_group:

permissions:
  contents: read

jobs:
  safe-migrate:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false

      - uses: dsecurity49/safe-migrate@v0.17.1
        with:
          path: migrations
          no-cache: 'true'
          changed-only: 'true'
```

`no-cache: 'true'` runs with conservative assumptions on syntactic and
intra-migration safety rules and lists any skipped cache-dependent checks.
Because it cannot see table row counts, existing indexes, views/triggers, or
replication state, treat it as a starter preview and switch to the encrypted
schema cache above (`safe-migrate init github-actions --path migrations --configure-secrets`) for production repositories.

## Security & operational notes

- **PR diff-scoped checks (`changed-only: 'true'`)**: inspects the
  `pull_request` or `merge_group` diff under `path` using NUL-delimited
  `git diff --raw -z --no-renames`. New `.sql` files are linted via
  `lint-chain --file-list-nul`; PRs with zero SQL changes exit `0` immediately
  with a clean report. Modifying or deleting an existing versioned migration
  emits a blocking `IMMUTABLE_MIGRATION_MODIFIED` or `MIGRATION_DELETED`
  finding (Flyway-style repeatable `R__*.sql` files are exempt from the
  immutability error).
- **Two-layer durable cache store**:
  - *Fast path (`actions/cache`)*: restores from OS-independent key prefix `safe-migrate-v14-<mode>-<baseline>-` (with automatic fallback to OS-scoped keys).
  - *Durable fallback (encrypted artifact)*: when `encrypted-cache: 'true'`, `sync: 'true'` also uploads the `SMENC001` ciphertext as a workflow artifact (`safe-migrate-baseline-<baseline>`, retained for `baseline-retention-days`). On a cache miss, PR jobs with `actions: read` restore the latest default-branch artifact with bounded zip extraction (64 MiB cap, zip-slip/symlink checks, and `SMENC001` magic verification). Plaintext caches are never uploaded as artifacts.
- **Trusted configuration (`config` & `config-ref`)**: passing `config` works
  with a single `safe-migrate.toml` locally (plaintext) and in CI (encrypted),
  because the Action passes `--encrypted-cache` directly to the CLI. To load
  `safe-migrate.toml` from a trusted branch rather than the PR working tree,
  set `config: safe-migrate.toml` together with `config-ref: ${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}` (or `origin/main`
  when `actions/checkout` fetches `main`; reads the blob directly via
  `git cat-file` and falls back to built-in defaults if absent).
- **SHA-pinned binary fast path**: pinning `dsecurity49/safe-migrate@<40-char-sha>`
  attempts to download the matching release binary and verify its SLSA build
  provenance via `gh attestation verify` (asserting the exact commit digest and
  repository ID), falling back cleanly to `cargo install --locked` for
  unreleased commits or when `gh`/`python3` is unavailable.
- **Database login**: `sync` records `current_user`, `session_user`, role
  memberships, `search_path`, and `lock_timeout` / `statement_timeout`. A
  dedicated read-only catalog user minimizes credential blast radius, while
  connecting as the migration role yields exact `SET ROLE` and ownership checks.
- **What is cached**: schema objects, dependencies, statistics (`reltuples`),
  roles, privileges, version, search path, and timeouts, encrypted with
  XChaCha20-Poly1305 (`SMENC001` wrapping `SMCACHE15`). Password hashes,
  `DATABASE_URL`, and `pg_subscription.subconninfo` are never queried or stored.
- **Forks & Dependabot**: fork PRs do not receive repository secrets and fail
  preflight before downloading the cache. Do not use `pull_request_target` to
  run untrusted PR code with secrets.
- **Required checks**: keep the PR workflow free of `paths:` filters if it is a
  required status check, so skipped workflows do not leave PRs permanently
  `Pending` (use `changed-only: 'true'` for instant no-op passes instead).

## Failure & recovery

| Condition | Outcome | Fix |
| --- | --- | --- |
| No cache or artifact restored, or outdated cache format (`< V14`) | Exit `1` (operational failure) | Run **Refresh safe-migrate baseline** (and ensure `actions: read` is set for artifact fallback). |
| Missing or non-64-hex `SAFE_MIGRATE_CACHE_KEY` | Exit `1` before DB or SQL access | Rotate key with `safe-migrate init cache-key --set-github-secret` and refresh. |
| Schema cache older than `stale_stats_days` (default `7`) | Analysis runs with `Tainted` confidence and stderr warning | Run **Refresh safe-migrate baseline**. |
| `Tier1` finding (or modified/deleted versioned migration) | Exit `2` (or exit `0` when `advisory: 'true'`) | Fix the migration SQL per the reported `recipe`. |

## Action inputs and outputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `""` | Migration file or directory to analyze. Omit only when `sync: 'true'` for refresh-only jobs. |
| `mode` | `auto` | `auto` (`lint` for file, `lint-chain` for directory, `sync-only` when `path` is empty and `sync: 'true'`), `lint`, `lint-chain`, or `sync-only`. |
| `sync` | `"false"` | Refresh the schema cache from `DATABASE_URL` in this trusted job. |
| `schemas` | `""` | Optional comma-separated schema scope passed to `sync` (requires `sync: 'true'`). |
| `baseline` | `default` | Logical managed-cache name (use distinct names for multiple target databases). |
| `baseline-retention-days` | `"30"` | Retention period in days (`1`–`90`) for the encrypted durable artifact fallback. |
| `cache` | `""` | Explicit cache file path; disables automatic GitHub cache/artifact restore and save. |
| `config` | `""` | Explicit `safe-migrate.toml` path (when empty, built-in defaults apply). |
| `config-ref` | `""` | Optional trusted git ref (e.g., `origin/main`) to read `config` from via `git cat-file blob` (requires `config`). |
| `encrypted-cache` | `"true"` | Encrypt/decrypt the cache with `SAFE_MIGRATE_CACHE_KEY` (passes `--encrypted-cache` to the CLI). |
| `no-cache` | `"false"` | Explicit degraded SQL-only analysis (`Tainted` confidence); requires no secrets or database. Incompatible with `cache`, `sync`, and `schemas`. |
| `changed-only` | `"false"` | Analyze only SQL migrations changed in `pull_request` or `merge_group` diffs. |
| `output-dir` | `safe-migrate-artifacts` | Workspace-relative directory for JSON, Markdown, and diagnostic logs. |
| `advisory` | `"false"` | Do not fail the job on exit `2` (`Tier1` findings); operational errors (exit `1`) still fail. |

| Output | Description |
| --- | --- |
| `json-report` | Path to `safe-migrate-report.json` (empty on sync-only runs). |
| `markdown-report` | Path to `safe-migrate-report.md` (empty on sync-only runs). |
| `diagnostic-log` | Path to captured stderr diagnostics. |
| `exit-code` | `0` (clean/`Tier2`/`Tier3`), `1` (operational error), or `2` (`Tier1` findings). |
| `cache-path` | Resolved cache file path. |
| `sync-status` | `not-requested`, `refreshed`, or `failed`. |
| `baseline-source` | `synced`, `github-cache`, `github-artifact`, `explicit-file`, or `unavailable`. |
