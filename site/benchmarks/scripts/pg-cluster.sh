#!/usr/bin/env bash
set -euo pipefail

# Starts, seeds, checks, or stops ephemeral local PostgreSQL 15, 18, and 19
# benchmark instances without touching system services or /etc.
#
# Usage:
#   pg-cluster.sh start <15|18|19|all>
#   pg-cluster.sh stop  <15|18|19|all>
#   pg-cluster.sh url   <15|18|19>

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SEED_SQL="$SCRIPT_DIR/../seed/schema.sql"
BENCH_PG_DIR="${BENCH_PG_DIR:-$HOME/.local/bench-pg}"
BENCH_DATA_DIR="${BENCH_DATA_DIR:-/tmp/safe-migrate-bench-pg}"

port_for() {
  case "$1" in
    15) echo 55415 ;;
    18) echo 55418 ;;
    19) echo 55419 ;;
    *) echo "Unsupported PG version: $1" >&2; exit 1 ;;
  esac
}

pg_env_for() {
  local ver="$1"
  if [ -x "/usr/lib/postgresql/$ver/bin/postgres" ]; then
    PG_BIN="/usr/lib/postgresql/$ver/bin"
    PG_LIB=""
  elif [ -x "$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/bin/postgres" ]; then
    PG_BIN="$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/bin"
    PG_LIB="$BENCH_PG_DIR/root/usr/lib/x86_64-linux-gnu:$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/lib"
  else
    echo "PostgreSQL $ver binaries not found. Run install-postgres.sh first." >&2
    exit 1
  fi
}

run_pg() {
  if [ -n "$PG_LIB" ]; then
    LD_LIBRARY_PATH="$PG_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$@"
  else
    "$@"
  fi
}

start_one() {
  local ver="$1"
  local port
  port="$(port_for "$ver")"
  local pgdata="$BENCH_DATA_DIR/pg$ver"
  local sockdir="$BENCH_DATA_DIR/sock$ver"
  pg_env_for "$ver"

  stop_one "$ver" >/dev/null 2>&1 || true
  rm -rf "$pgdata" "$sockdir"
  mkdir -p "$pgdata" "$sockdir"

  echo "Initializing PostgreSQL $ver cluster on port $port..."
  run_pg "$PG_BIN/initdb" -D "$pgdata" -U postgres --auth=trust --encoding=UTF8 --no-locale >/dev/null

  cat >> "$pgdata/postgresql.conf" << EOF
listen_addresses = '127.0.0.1'
port = $port
unix_socket_directories = '$sockdir'
wal_level = logical
max_wal_senders = 4
max_replication_slots = 4
fsync = off
synchronous_commit = off
full_page_writes = off
shared_buffers = 128MB
max_connections = 50
EOF

  run_pg "$PG_BIN/pg_ctl" -D "$pgdata" -l "$BENCH_DATA_DIR/pg$ver.log" -w start >/dev/null
  run_pg "$PG_BIN/createdb" -h 127.0.0.1 -p "$port" -U postgres bench
  echo "Seeding PG $ver database 'bench'..."
  run_pg "$PG_BIN/psql" -h 127.0.0.1 -p "$port" -U postgres -d bench -v ON_ERROR_STOP=1 -f "$SEED_SQL" >/dev/null
  local full_ver
  full_ver="$(run_pg "$PG_BIN/psql" -h 127.0.0.1 -p "$port" -U postgres -d bench -tAc "SHOW server_version;")"
  local orders_rows
  orders_rows="$(run_pg "$PG_BIN/psql" -h 127.0.0.1 -p "$port" -U postgres -d bench -tAc "SELECT reltuples::bigint FROM pg_class WHERE relname = 'orders';")"
  echo "PG $ver ready ($full_ver) on 127.0.0.1:$port (orders reltuples=$orders_rows)"
}

stop_one() {
  local ver="$1"
  local pgdata="$BENCH_DATA_DIR/pg$ver"
  pg_env_for "$ver"
  if [ -f "$pgdata/postmaster.pid" ]; then
    run_pg "$PG_BIN/pg_ctl" -D "$pgdata" -m immediate stop >/dev/null 2>&1 || true
  fi
}

cmd="${1:-}"
target="${2:-all}"

case "$cmd" in
  start)
    if [ "$target" = "all" ]; then
      for v in 15 18 19; do start_one "$v"; done
    else
      start_one "$target"
    fi
    ;;
  stop)
    if [ "$target" = "all" ]; then
      for v in 15 18 19; do stop_one "$v"; done
    else
      stop_one "$target"
    fi
    ;;
  url)
    echo "postgres://postgres@127.0.0.1:$(port_for "$target")/bench"
    ;;
  *)
    echo "Usage: $0 {start|stop|url} <15|18|19|all>" >&2
    exit 1
    ;;
esac
