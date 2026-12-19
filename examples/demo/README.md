# Zero-Database Demo

Try `safe-migrate` offline in 30 seconds without connecting to PostgreSQL.

This directory ships a pre-synced Cache V13 snapshot (`.safe-migrate.cache`) for a sample `demo_app` database on PostgreSQL 16.4 with two tables:

- `public.users` — 500,000 rows (`id`, `email`, `status`, `created_at`)
- `public.orders` — 2,500,000 rows (`id`, `user_id`, `total_cents`, `created_at`)

## 1. Inspect the sample snapshot

```bash
safe-migrate cache inspect --cache examples/demo/.safe-migrate.cache
```

## 2. Lint a safe migration (exits `0`)

```bash
safe-migrate lint \
  --cache examples/demo/.safe-migrate.cache \
  --config examples/demo/safe-migrate.toml \
  --file examples/demo/001_safe_migration.sql
```

`001_safe_migration.sql` sets `lock_timeout` and `statement_timeout` and uses `CREATE INDEX CONCURRENTLY IF NOT EXISTS`, so it passes with verdict `SAFE` and exit code `0`.

## 3. Catch a blocking index build (exits `2`)

```bash
safe-migrate lint \
  --cache examples/demo/.safe-migrate.cache \
  --config examples/demo/safe-migrate.toml \
  --file examples/demo/002_blocking_index.sql
```

`002_blocking_index.sql` builds a non-concurrent index on `public.orders` (2,500,000 rows), halting with `require-concurrent-index` and exit code `2`.

## 4. Catch a table rewrite and unbounded DELETE (exits `2`)

```bash
safe-migrate lint \
  --cache examples/demo/.safe-migrate.cache \
  --config examples/demo/safe-migrate.toml \
  --file examples/demo/003_dangerous_rewrite.sql
```

`003_dangerous_rewrite.sql` rewrites `public.orders.total_cents` from `integer` to `bigint` under an `ACCESS EXCLUSIVE` lock without timeouts, then runs an unbounded `DELETE FROM public.orders`, halting with exit code `2`.

## 5. Compare with `--no-cache` mode (zero snapshot)

```bash
safe-migrate lint --no-cache --file examples/demo/002_blocking_index.sql
```

Even without `.safe-migrate.cache`, `--no-cache` catches the blocking index (as `WARN` until a baseline proves the table size), flags `003_dangerous_rewrite.sql` with `HALT` (exit `2`), and lists which catalog-dependent checks were skipped until you run `safe-migrate sync`.
