# CLI and Report Contract

Technical reference for safe-migrate v0.16.0: CLI flags, `safe-migrate.toml`,
exit codes, JSON v3 schemas, Cache V13 (`SMCACHE13`), and precision boundaries.

## 1. CLI commands and flags

| Command | Behavior |
| --- | --- |
| `lint --file <path>` | Analyze a single `.sql` file. |
| `lint-chain --dir <path>` | Analyze `.sql` files in order (`--dir`, repeated `--file`, or `--file-list-nul`), carrying schema state across files. |
| `sync` | Read PostgreSQL catalogs in a `READ ONLY, REPEATABLE READ` transaction and atomically write the cache (`--out <path>`, default `.safe-migrate.cache`). Supports localhost, Unix sockets, or remote TLS (`sslmode=require\|verify-ca\|verify-full`, optional `sslrootcert`); plaintext remote connections are rejected. |
| `cache inspect` | Print cache provenance, PostgreSQL version, timeouts, and object counts offline (`--cache <path>`, `--json`). Never prints object, role, column, or dependency names. |
| `rules` | List all 47 primary rules (`--rule <id>` for one rule, `--json` for machine output). |
| `init github-actions --path <dir>` | Write `.github/workflows/safe-migrate-baseline.yml` and `.github/workflows/safe-migrate.yml` (`--branch <name>`, `--configure-secrets`). |
| `init cache-key` | Generate a 32-byte (64-char hex) encryption key (`--set-github-secret` pipes to `gh secret set SAFE_MIGRATE_CACHE_KEY`). |

### Key flags

| Flag | Commands | Purpose |
| --- | --- | --- |
| `--config <path>` | `lint`, `lint-chain`, `sync` | Explicit TOML config (must exist); otherwise loads `safe-migrate.toml` if present. Unknown keys or rule IDs exit `1`. |
| `--cache <path>` / `--no-cache` | `lint`, `lint-chain` | Cache file path (default `.safe-migrate.cache`), or bypass cache (`Tainted` confidence). |
| `--encrypted-cache` | `lint`, `lint-chain`, `sync` | Require `SAFE_MIGRATE_CACHE_KEY` to read/write encrypted caches (overrides TOML). |
| `--no-auto-sync` | `lint`, `lint-chain` | Skip `auto_sync = true` refresh for this run. |
| `--assume-in-transaction` / `--no-assume-in-transaction` | `lint`, `lint-chain` | Assume each file runs inside an implicit transaction block (or override TOML). |
| `--assume-pg-version <num>` | `lint`, `lint-chain` | Assume PostgreSQL version (e.g. `170000`, `180000`); caps baseline version downward when lower. |
| `--target-database <name>` | `lint`, `lint-chain` | Target database name for database-qualified statements (e.g. `REINDEX DATABASE`). |
| `--schemas <a,b>` | `sync` | Limit sync to specific user schemas (overrides TOML `schemas`). |

### Configuration (`safe-migrate.toml`)

| Key | Default | Purpose |
| --- | --- | --- |
| `schemas` | all user schemas | Limit sync and resolution to listed schemas. |
| `tier1_threshold_rows` / `tier2_threshold_rows` | `100000` / `10000` | Row thresholds for `Tier1` (`HALT`) and `Tier2` (`CAUTIOUS`) size-aware rules. |
| `default_rows` | `10000` | Fallback row estimate when table stats are missing. |
| `toast_width_threshold_bytes` | `2048` | Average row width threshold for TOAST rewrite escalation. |
| `stale_stats_days` | `7` | Days before a cache is marked `"stale"`. |
| `auto_sync` | `false` | Refresh cache before linting; falls back to existing V13 cache (`auto_sync: "failed"`) or no baseline (`Tainted`) on error. |
| `cache_encryption` | `false` | Require encrypted caches (`SMENC001`) via `SAFE_MIGRATE_CACHE_KEY`. |
| `allow_inline_suppressions` | `false` | Allow `-- safe-migrate: ignore(<id>)` in SQL; when `false`, emits a `Tier1` finding. |
| `assume_in_transaction` | `false` | Treat each migration file as wrapped in a transaction block. |
| `assume_pg_version` | none | Assumed `server_version_num` (`140000`–`189999`). |
| `target_database` | none | Target database name for database-level DDL. |
| `[rules.<id>]` | — | Per-rule `disabled = true\|false` and (where supported) `tier1_threshold_rows` / `tier2_threshold_rows`. |

## 2. Output modes and exit codes

Output modes (`--json`, `--markdown`, `--interactive`, `--report-dir <dir>`) are mutually exclusive; combining them exits `2`. Warnings and errors always go to `stderr`; `--json` and `--markdown` write clean output to `stdout`; `--report-dir` writes both `safe-migrate-report.json` and `safe-migrate-report.md` in one pass.

| Verdict | Condition | Exit code |
| --- | --- | --- |
| `HALT` | At least one `Tier1` finding | `2` |
| `CAUTIOUS` | No `Tier1`, and at least one `Tier2` finding or unevaluated `Tier1`-capable check | `0` |
| `SAFE WITH RISK` | Only `irreversible-migration` (`Tier3`) | `0` |
| `SAFE` | Clean or advisory-only | `0` |
| Operational error | Syntax, I/O, invalid TOML, corrupt/outdated cache, missing key, or bad flags (`2`) | `1` (or `2` for CLI usage) |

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
      "scope": "chain",
      "summary": "Referenced object could not be resolved from the baseline.",
      "file": "migrations/002.sql",
      "statement_index": 1
    }
  ],
  "not_evaluated": [
    {
      "rule_id": "size-aware-add-column",
      "tier": "Tier1",
      "cause": "missing_table_statistics",
      "sql": "ALTER TABLE items ADD COLUMN c text;",
      "recipe": "Run `safe-migrate sync` after `ANALYZE` so row statistics are available.",
      "missing_schemas": []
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

- `violations[*].certainty` is omitted when `"Exact"`.
- `rules` maps every `rule_id` appearing in `violations` or `not_evaluated` to its human title.
- Disabled or inline-suppressed rules are omitted from both `violations` and `not_evaluated`.
- `baseline.status` is `"available"`, `"stale"`, or `"unavailable"`; `baseline.auto_sync` is `"not_requested"`, `"refreshed"`, `"failed"`, or `"bypassed"`.

### Rule catalog (`rules --json`)

Run `safe-migrate rules --json` for the live `schema_version: 3` catalog of all 47 primary rules (`id`, `title`, `default_tier`, `impact`, `summary`, `recipe`, `supported_configuration_fields`, and `effective`).

## 4. Cache V13 (`SMCACHE13`) and encryption

- **Encryption envelope (`SMENC001`)**: when `cache_encryption = true` or `--encrypted-cache` is set, the file wraps the compressed payload in `SMENC001` + 24-byte nonce + `XChaCha20-Poly1305` ciphertext using `SAFE_MIGRATE_CACHE_KEY` (32 bytes, 64 hex chars). Plaintext and encrypted modes never mix.
- **Compressed payload**: zstd frame (capped at 256 MiB decompressed) containing the 9-byte magic `SMCACHE13` and a deterministic `bincode` `DbCache` payload (sorted maps/sets, strict rejection of pre-V13 caches and trailing bytes; run `safe-migrate sync` to upgrade older caches).
- **What is synced**: PostgreSQL version, session user/search_path/timeouts, schemas, roles/ACLs, relations/columns/stats (`reltuples` and per-column `pg_stats` summaries—use `--encrypted-cache` for production databases), constraints, indexes, partitions, views/dependencies, types, routines, casts, sequences, extensions, and logical replication metadata (publications, slots, redacted subscriptions—passwords and `subconninfo` are never read).

## 5. Confidence boundaries

`confidence` is `"Exact"` when every statement and referenced object is modeled from a fresh baseline, and `"Tainted"` when safe-migrate encounters unmodeled SQL or incomplete baseline evidence:

| Area | Exact | Tainted boundary |
| --- | --- | --- |
| DDL & expressions | Modeled DDL, static SQL in `DO` blocks, and catalog conflicts (`chain-conflict`). | Unmodeled SQL clauses, dynamic `EXECUTE`, CTAS query projections, or unparseable catalog expressions. |
| Partitions & indexes | Range/list/default partition checks, catalog-synced index/view dependencies. | Expression partition keys, missing ancestor bounds, or complex unmodeled local expressions. |
| Routines & casts | Signatures, `OR REPLACE` compatibility, `LANGUAGE sql` / `BEGIN ATOMIC` bodies, `CREATE`/`DROP CAST`. | Non-SQL string bodies (`AS '...'`), overloaded aggregate support functions, or `--no-cache` cast lookups. |
| Roles, policies & replication | Explicit grants, `SET ROLE` chains, publication membership, disconnected subscriptions. | `GRANT ... ON ALL TABLES IN SCHEMA`, policy expression rewrites, partitioned publication edits without `ONLY`, connected subscription DDL. |
| Timeouts & stats | Session/`SET LOCAL`/`RESET`/savepoint timeout tracking and synced `pg_stats`. | Running with `--no-cache` or unanalyzed tables (`reltuples = -1`). |
