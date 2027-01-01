# Open Detection Benchmark Corpus

Reproducible 300-case PostgreSQL migration safety detection benchmark corpus evaluated across **PostgreSQL 15.20**, **PostgreSQL 18.7**, and **PostgreSQL 19.0** for `safe-migrate`, `Squawk`, `Eugene` (`lint` and `trace`), `pgfence`, and `MigrationPilot`.

Every SQL migration file, database seed script, tool installer, PostgreSQL cluster script, runner, and machine-generated result file lives in this directory so anyone can audit and reproduce every reported number independently.

## Directory Layout

- `seed/schema.sql`: Deterministic PostgreSQL schema and realistic seed data (~700k rows across 11 tables, partitioned `events`, views, materialized views, triggers, RLS policies, and logical replication publications). Runs identically on PG 15, 18, and 19.
- `cases/`: 300 standalone SQL migration files (`001_*.sql` through `300_*.sql`, 204 unsafe + 96 safe controls) plus `cases/manifest.json` with ground-truth labels, categories, and `min_pg` applicability (`15`: 290 cases, `18`: 296 cases, `19`: 300 cases).
- `scripts/install-postgres.sh`: Installs user-space PostgreSQL 15, 18, and 19 binaries from official PGDG Debian bookworm packages into `$HOME/.local/bench-pg` (reusing system `/usr/lib/postgresql/<ver>` when present) without modifying `/etc`.
- `scripts/install-tools.sh`: Builds `safe-migrate` (`--release --locked`), downloads prebuilt Linux x64 binaries for `squawk` (`v2.77.0`) and `eugene` (`0.8.5`), ensures Node 22+, and installs `@flvmnt/pgfence` (`0.10.0`) and `migrationpilot` (`1.6.4`) into `$HOME/.local/bench-tools`.
- `scripts/pg-cluster.sh`: Starts, seeds, and stops ephemeral local PostgreSQL 15 (`55415`), 18 (`55418`), and 19 (`55419`) instances with `wal_level = logical`.
- `scripts/generate-corpus.py`: Deterministically regenerates `cases/*.sql` and `cases/manifest.json`.
- `scripts/run-benchmarks.py`: Runs all 7 tool configurations across PostgreSQL 15, 18, and 19 and writes `results.json`.
- `results.json`: Machine-generated benchmark output consumed by the website at build time.

## Reproducing Locally

```sh
# 1. Install PostgreSQL 15, 18, and 19 binaries (user-space, no /etc edits)
./site/benchmarks/scripts/install-postgres.sh

# 2. Build safe-migrate (release) and install squawk, eugene, pgfence, migrationpilot
./site/benchmarks/scripts/install-tools.sh

# 3. Start and seed all three ephemeral PostgreSQL clusters
./site/benchmarks/scripts/pg-cluster.sh start all

# 4. Run the full 300-case benchmark across PG 15, 18, and 19
python3 ./site/benchmarks/scripts/run-benchmarks.py 15 18 19

# 5. Stop the ephemeral clusters when finished
./site/benchmarks/scripts/pg-cluster.sh stop all
```

## Scoring Rules & Methodology Notes

Every tool is run with its native PostgreSQL version flag and its strongest supported context mode (offline cache synced from live PG for `safe-migrate (cached)`, live `--db-url` / `--database-url` for `pgfence` and `MigrationPilot`, isolated cloned DB `bench_eugene` for `Eugene (trace)`). `results.json` records two symmetric scoring gates for every tool:

- **Blocking-only (default CI gate):**
  - **safe-migrate (cached & static)**: Flagged when `verdict == "HALT"` or `summary.tier1 > 0` (Tier 1 blocking findings only).
  - **pgfence**: Flagged when any check reports `HIGH` or `CRITICAL` risk (matching `--ci --max-risk high`) or any policy violation has severity `error`.
  - **MigrationPilot**: Flagged when `summary.criticalCount > 0` (its default `--fail-on critical` CI gate) with `--database-url` enabled.
  - **Squawk**: Flagged when `squawk check --reporter json --pg-version <ver>.0` emits any default diagnostic.
  - **Eugene (lint & trace)**: Flagged when `passed_all_checks == false`. `Eugene (trace)` runs against an isolated `bench_eugene` clone of `bench` (reset after any transaction-terminating statement) so no state leaks between cases.
- **Any-finding (warnings + errors):**
  - **safe-migrate (cached & static)**: Flagged when `summary.total > 0` (Tier 1, Tier 2, or Tier 3 findings).
  - **pgfence**: Flagged on any lock check or policy warning/error.
  - **MigrationPilot**: Flagged when `totalViolations > 0` (`--fail-on warning`).
  - **Squawk & Eugene**: Same as Blocking-only (single severity gate).

### Caveats to Read Alongside the Numbers

- **Parse / execution errors (`errors`)** are counted separately from FP/FN and excluded from evaluated Precision/Recall denominators (corpus-wide recall `TP / unsafe_cases` is also stored in `results.json`). `Eugene (trace)` executes inside a transaction, so commands that PostgreSQL forbids inside a transaction (`CREATE INDEX CONCURRENTLY`, `VACUUM`, `DROP DATABASE`, etc.) record 61-62 execution errors rather than false positives. `Eugene (lint)` records 1 parse error on PG 19 (`pg_version_specific`). `MigrationPilot` records 4 parser errors on PG 18 and 6 on PG 19 for newer PG 18/19 syntax (`NOT NULL NOT VALID`, `VIRTUAL` generated columns, `FOR ALL SEQUENCES`).
- **`safe-migrate (cached)` false positives (8 / 7 / 7 Blocking-only; 42 / 46 / 48 Any-finding across PG 15 / 18 / 19)** include schema-aware flags on `orders` and `payments` because both tables belong to `app_pub` (logical replication), where `ADD COLUMN` before subscriber rollout is flagged as `replicated-table-breaking-ddl`, plus missing timeouts and advisory warnings under Any-finding.
- **Squawk false positives (43-49)** come largely from `prefer-robust-stmts` flagging safe migrations that omit `IF NOT EXISTS` (including `CREATE INDEX CONCURRENTLY`, where `IF NOT EXISTS` can mask an `INVALID` index).
- Internal Rust micro-benchmarks (`docs/BENCHMARKS.md`) are intentionally kept separate from this detection benchmark corpus.
