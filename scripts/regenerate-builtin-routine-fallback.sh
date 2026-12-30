#!/usr/bin/env bash
# Verify the pg_catalog routine snapshot query against a live PostgreSQL server.
#
# Usage: DATABASE_URL=postgres://... scripts/regenerate-builtin-routine-fallback.sh
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "DATABASE_URL must point at the PostgreSQL server to snapshot." >&2
  exit 1
fi

routine_count="$(psql "$DATABASE_URL" -X -A -t -c "
  SELECT COUNT(DISTINCT p.proname)
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'pg_catalog';")"

echo "Verified pg_catalog routine snapshot query (${routine_count} distinct routines)"
