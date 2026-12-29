# CLI and Report Contract

Technical reference for safe-migrate v0.18.0: CLI flags, `safe-migrate.toml`,
exit codes, JSON v3 schemas, Cache V15 (`SMCACHE15`), precision boundaries, and
the Rust library API. In JSON reports and GitHub Action inputs, the synced
**schema cache** is referred to as `baseline`.

## 1. CLI commands and flags

| Command | Behavior |
| --- | --- |
| `lint --file <path>` | Analyze a single `.sql` file (`-f`). |
| `lint-chain --dir <path>` | Analyze `.sql` files in order (`-d`/`--dir`, repeated `--file`, or `--file-list-nul`), carrying schema state across files. |
| `sync` | Read PostgreSQL catalogs in a `READ ONLY, REPEATABLE READ` transaction and atomically write the schema cache (`--out <path>`, default `.safe-migrate.cache`). Supports localhost, Unix sockets, or remote TLS (`sslmode=require\|verify-ca\|verify-full`, optional `sslrootcert`); plaintext remote connections are rejected. |
| `cache inspect` | Print cache provenance, PostgreSQL version, timeouts, and object counts offline (`--cache <path>`, `--config <path>`, `--encrypted-cache`, `--json`). Never prints object, role, column, or dependency names. |
| `rules` | List all 81 primary rules (62 default-on, 19 opt-in; `--rule <id>` for one rule, `--config <path>`, `--json` for machine output). |
| `init github-actions --path <dir>` | Write `.github/workflows/safe-migrate-baseline.yml` and `.github/workflows/safe-migrate.yml` (`--branch <name>`, `--output-dir <dir>`, `--force`, `--configure-secrets`). |
| `init cache-key` | Generate a 32-byte (64-char hex) encryption key (`--set-github-secret` pipes to `gh secret set SAFE_MIGRATE_CACHE_KEY`). |

Global flag: `--no-color` disables ANSI color output.

### Key flags

| Flag | Commands | Purpose |
| --- | --- | --- |
| `--config <path>` | `lint`, `lint-chain`, `sync`, `cache inspect`, `rules` | Explicit TOML config (must exist); otherwise loads `safe-migrate.toml` if present. Unknown keys or rule IDs exit `1`. |
| `--cache <path>` / `--no-cache` | `lint`, `lint-chain` | Schema cache file path (default `.safe-migrate.cache`), or bypass cache (`Tainted` confidence). |
| `--encrypted-cache` | `lint`, `lint-chain`, `sync`, `cache inspect` | Require `SAFE_MIGRATE_CACHE_KEY` to read/write encrypted caches (overrides TOML). |
| `--no-auto-sync` | `lint`, `lint-chain` | Skip `auto_sync = true` refresh for this run. |
| `--framework <name>` | `lint`, `lint-chain` | Runner preset (`prisma`, `drizzle`, `flyway`, `liquibase`, `diesel`, `sqlx`, `goose`, `alembic`, `rails`, `supabase`, `golang-migrate`). All except `golang-migrate` default `assume_in_transaction` to `true`. |
| `--layout <name>` | `lint-chain` | Directory discovery layout (`auto`, `flat`, `prisma`, `diesel`, `drizzle`, `supabase`, `flyway`, `golang-migrate`). |
| `--assume-in-transaction` / `--no-assume-in-transaction` | `lint`, `lint-chain` | Assume each file runs inside an implicit transaction block (overrides `framework` and TOML). |
| `--strict-lock-timeout` / `--no-strict-lock-timeout` | `lint`, `lint-chain` | Escalate missing `lock_timeout` findings to blocking `Tier1` (`HALT`). |
| `--assume-pg-version <num>` | `lint`, `lint-chain` | Assume PostgreSQL version (e.g. `170000`, `180000`, `190000`); caps cache version downward when lower. |
| `--target-database <name>` | `lint`, `lint-chain` | Target database name for database-qualified statements (e.g. `REINDEX DATABASE`). |
| `--schemas <a,b>` | `sync` | Limit sync to specific user schemas (overrides TOML `schemas`). |

### Configuration (`safe-migrate.toml`)

| Key | Default | Purpose |
| --- | --- | --- |
| `schemas` | all user schemas | Limit sync and resolution to listed schemas. |
| `framework` | none | Runner preset (same 11 values as `--framework`); sets default `assume_in_transaction` when not explicitly set. |
| `tier1_threshold_rows` / `tier2_threshold_rows` | `100000` / `10000` | Row thresholds for `Tier1` (`HALT`) and `Tier2` (`CAUTIOUS`) size-aware rules. |
| `default_rows` | `10000` | Fallback row estimate when table stats are missing. |
| `toast_width_threshold_bytes` | `2048` | Average row width threshold for TOAST rewrite escalation. |
| `stale_stats_days` | `7` | Days before a cache is marked `"stale"`. |
| `auto_sync` | `false` | Refresh cache before linting; falls back to existing V15 cache (`auto_sync: "failed"`) or no cache (`Tainted`) on error. |
| `cache_encryption` | `false` | Require encrypted caches (`SMENC001`) via `SAFE_MIGRATE_CACHE_KEY`. |
| `allow_inline_suppressions` | `false` | Allow `-- safe-migrate: ignore(<id>)` in SQL; when `false`, emits a blocking `Tier1` finding. |
| `assume_in_transaction` | none (`false` if no `framework`) | Override whether each migration file runs inside an implicit transaction block. |
| `strict_lock_timeout` | `false` | Escalate missing `lock_timeout` findings to blocking `Tier1` (`HALT`). |
| `assume_pg_version` | none | Assumed `server_version_num` (`140000`–`199999`). |
| `target_database` | none | Target database name for database-level DDL. |
| `[rules.<id>]` | none | Per-rule `disabled = true\|false` and (where supported) `tier1_threshold_rows` / `tier2_threshold_rows`. Legacy `disabled_rules = ["<id>"]` is also accepted. |

## 2. Output modes and exit codes

Output modes (`--json`, `--markdown`, `-i`/`--interactive`, `--report-dir <dir>`) are mutually exclusive; combining them exits `2`. Warnings and errors always go to `stderr`; `--json` and `--markdown` write clean output to `stdout`; `--report-dir` writes both `safe-migrate-report.json` and `safe-migrate-report.md` in one pass.

| Verdict | Finding label / tier | Condition | Exit code |
| --- | --- | --- | --- |
| `HALT` | `[HALT]` (`Tier1`) | At least one `Tier1` finding | `2` |
| `CAUTIOUS` | `[WARN]` (`Tier2`) | No `Tier1`, and at least one `Tier2` finding or unevaluated `Tier1`-capable check | `0` |
| `SAFE WITH RISK` | `[SAFE]` (`Tier3`) | Only `irreversible-migration` (`Tier3`) | `0` |
| `SAFE` | `[SAFE]` (`Tier3`) | Clean or advisory-only | `0` |
| Operational error | n/a | Syntax, I/O, invalid TOML, corrupt/outdated cache, or missing key | `1` |
| CLI usage error | n/a | Invalid flags or arguments (emitted by argument parser; note overlap with `HALT` exit `2`) | `2` |

## 3. JSON schemas (Version 3)

### Lint report (`lint --json`, `lint-chain --json`)

```json
{
  "schema_version": 3,
  "confidence": "Exact",
  "verdict": "HALT",
  "summary": { "total": 1, "tier1": 1, "tier2": 0, "tier3": 0 },
  "evidence": [
    {
      "code": "unknown_object_state",
      "scope": "statement",
      "summary": "Referenced object could not be resolved from the baseline.",
      "location": { "file": "migrations/002.sql", "statement_index": 1 }
    }
  ],
  "not_evaluated": [
    {
      "rule_id": "size-aware-add-column",
      "tier": "Tier1",
      "cause": "missing_table_statistics",
      "sql": "ALTER TABLE items ADD COLUMN c text;",
      "recipe": "Run `safe-migrate sync` after `ANALYZE` so row statistics are available."
    }
  ],
  "rules": {
    "require-concurrent-index": "Require concurrent index",
    "size-aware-add-column": "Size-aware add column"
  },
  "baseline": {
    "status": "available",
    "created_at_unix_secs": 1732600000,
    "source_database": "app",
    "schemas": ["public"],
    "auto_sync": "not_requested",
    "observed_settings": {
      "lock_timeout_ms": 5000,
      "statement_timeout_ms": 900000
    }
  },
  "violations": [
    {
      "rule_id": "require-concurrent-index",
      "object_kind": "Index",
      "object_name": "public.items_idx",
      "tier": "Tier1",
      "reason": "CREATE INDEX on table 'public.items' blocks writes.",
      "recipe": "Use CREATE INDEX CONCURRENTLY outside a transaction.",
      "sql": "CREATE INDEX items_idx ON items (id);",
      "statement_index": 2,
      "location": { "file": "migrations/001.sql", "line": 4, "column": 1 }
    }
  ]
}
```

- `violations[*].certainty` is omitted when `"Exact"` and otherwise `"Assumed"` or `"Tainted"`.
- `not_evaluated[*].missing_schemas` is omitted when empty.
- `rules` maps every `rule_id` appearing in `violations` or `not_evaluated` to its human title.
- Disabled or inline-suppressed rules are omitted from both `violations` and `not_evaluated`.
- `baseline.status` is `"available"`, `"stale"`, or `"unavailable"`; `baseline.auto_sync` is `"not_requested"`, `"refreshed"`, `"failed"`, or `"bypassed"`.
- When the GitHub Action exits `1` with an operational error, it writes a fallback `{ "artifact_schema_version": 1, "status": "operational_error", "exit_code": 1, "message": "..." }` to `safe-migrate-report.json`.

### Rule catalog (`rules --json`)

Run `safe-migrate rules --json` for the live `schema_version: 3` catalog of all 81 primary rules (`id`, `title`, `default_tier`, `impact`, `summary`, `recipe`, `supported_configuration_fields`, `default_enabled`, and `effective`).

## 4. Cache V15 (`SMCACHE15`) and encryption

- **Encryption envelope (`SMENC001`)**: when `cache_encryption = true` or `--encrypted-cache` is set, the file wraps the compressed payload in `SMENC001` + 24-byte nonce + `XChaCha20-Poly1305` ciphertext using `SAFE_MIGRATE_CACHE_KEY` (32 bytes, 64 hex chars). Plaintext and encrypted modes never mix.
- **Compressed payload**: zstd frame (capped at 256 MiB decompressed) containing the 9-byte magic `SMCACHE15` and a deterministic `bincode` `DbCache` payload (sorted maps/sets, strict rejection of pre-V15 caches and trailing bytes; run `safe-migrate sync` to upgrade older caches).
- **What is synced**: PostgreSQL version, session user/search_path/timeouts, schemas, roles/default privileges/ACLs (including non-table privilege matrices), relations/columns/stats (`reltuples` and per-column `pg_stats` summaries; use `--encrypted-cache` for production databases), constraints, indexes, partitions, views/dependencies, types, routines, casts, sequences, extensions, cluster objects (access methods, tablespaces, event triggers), foreign-data wrappers (FDWs, servers, user mappings, foreign tables), extensibility catalogs (languages, transforms, operators, operator families/classes, collations, conversions, text search objects), and logical replication metadata (publications, slots, and redacted subscriptions; passwords and `subconninfo` are never read).

## 5. Confidence boundaries

`confidence` is `"Exact"` when every statement and referenced object is modeled from a fresh schema cache, and `"Tainted"` when safe-migrate encounters unmodeled SQL or incomplete cache evidence:

| Area | Exact | Tainted boundary |
| --- | --- | --- |
| DDL & expressions | Modeled DDL, static SQL in `DO` blocks, and catalog conflicts (`chain-conflict`). | Unmodeled SQL clauses, dynamic `EXECUTE`, CTAS query projections, or unparseable catalog expressions. |
| Partitions & indexes | Range/list/default partition checks, catalog-synced index/view dependencies. | Expression partition keys, missing ancestor bounds, or complex unmodeled local expressions. |
| Routines & casts | Signatures, `OR REPLACE` compatibility, `LANGUAGE sql` / `BEGIN ATOMIC` bodies, `CREATE`/`DROP CAST`. | Non-SQL string bodies (`AS '...'`), overloaded aggregate support functions, or `--no-cache` cast lookups. |
| Roles, policies & replication | Explicit grants, `SET ROLE` chains, publication membership, disconnected subscriptions. | `GRANT ... ON ALL TABLES IN SCHEMA`, policy expression rewrites, partitioned publication edits without `ONLY`, connected subscription DDL. |
| Timeouts & stats | Session/`SET LOCAL`/`RESET`/savepoint timeout tracking and synced `pg_stats`. | Running with `--no-cache` or unanalyzed tables (`reltuples = -1`). |

## 6. Rust library API (`safe_migrate::api`)

Embed safe-migrate directly in Rust tools via `safe_migrate::api` (`Config`, `Baseline`, `AnalysisOutcome`):

```rust
use safe_migrate::api::{self, Baseline, Config};
use std::path::Path;

fn lint_file() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load_from_file(Path::new("safe-migrate.toml"))?;
    let baseline = Baseline::load_optional(Path::new(".safe-migrate.cache"), &config)?;
    let outcome = api::analyze(&config, "migrations/20261126_add_index.sql", "CREATE INDEX orders_user_id_idx ON public.orders (user_id);", &baseline)?;

    if outcome.should_halt() {
        eprintln!("{}", outcome.markdown());
    }
    Ok(())
}
```

Cargo features `cli`, `sync`, and `cache-io` are enabled by default; building the library with `--no-default-features` produces a pure-Rust, WASM-compatible analyzer using `Baseline::unavailable()` or `Baseline::from_uncompressed_bytes(&[u8])`.

See [docs.rs/safe-migrate](https://docs.rs/safe-migrate) for the full API reference.
