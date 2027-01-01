#!/usr/bin/env bash
set -euo pipefail

# Installs user-space PostgreSQL 15, 18, and 19 binaries from official PGDG Debian
# bookworm packages into BENCH_PG_DIR (default: $HOME/.local/bench-pg) without
# modifying /etc or system PostgreSQL clusters. If a system installation already
# exists under /usr/lib/postgresql/<ver>/bin/postgres, it is reused directly.

BENCH_PG_DIR="${BENCH_PG_DIR:-$HOME/.local/bench-pg}"
PGDG_BASE="https://apt.postgresql.org/pub/repos/apt"
PGDG_DIST="bookworm-pgdg"
UA="Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
VERSIONS=("15" "18" "19")

mkdir -p "$BENCH_PG_DIR/downloads" "$BENCH_PG_DIR/root"

need_pgdg=0
for ver in "${VERSIONS[@]}"; do
  if [ -x "/usr/lib/postgresql/$ver/bin/postgres" ] || [ -x "$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/bin/postgres" ]; then
    echo "PostgreSQL $ver already available."
  else
    need_pgdg=1
  fi
done

if [ "$need_pgdg" -eq 1 ]; then
  PACKAGES_FILE="$BENCH_PG_DIR/downloads/Packages.txt"
  echo "Fetching PGDG package index ($PGDG_DIST)..."
  curl -fsSL -A "$UA" "$PGDG_BASE/dists/$PGDG_DIST/main/binary-amd64/Packages.gz" | gunzip > "$PACKAGES_FILE"

  resolve_pkg_path() {
    local pkg="$1"
    python3 - "$PACKAGES_FILE" "$pkg" << 'PY'
import sys
path, target = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as f:
    for block in f.read().strip().split("\n\n"):
        meta = {}
        for line in block.splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                meta[k] = v
        if meta.get("Package") == target and "Filename" in meta:
            print(meta["Filename"])
            sys.exit(0)
sys.exit(1)
PY
  }

  download_and_extract() {
    local pkg="$1"
    local rel
    rel="$(resolve_pkg_path "$pkg")"
    local deb="$BENCH_PG_DIR/downloads/$(basename "$rel")"
    if [ ! -f "$deb" ]; then
      echo "Downloading $pkg ($(basename "$rel"))..."
      curl -fsSL -A "$UA" "$PGDG_BASE/$rel" -o "$deb"
    fi
    dpkg-deb -x "$deb" "$BENCH_PG_DIR/root"
  }

  download_and_extract "libpq5"
  for ver in "${VERSIONS[@]}"; do
    if [ ! -x "/usr/lib/postgresql/$ver/bin/postgres" ] && [ ! -x "$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/bin/postgres" ]; then
      download_and_extract "postgresql-client-$ver"
      download_and_extract "postgresql-$ver"
    fi
  done
fi

echo "Verifying PostgreSQL binaries:"
for ver in "${VERSIONS[@]}"; do
  if [ -x "/usr/lib/postgresql/$ver/bin/postgres" ]; then
    bin_dir="/usr/lib/postgresql/$ver/bin"
    lib_path=""
  else
    bin_dir="$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/bin"
    lib_path="$BENCH_PG_DIR/root/usr/lib/x86_64-linux-gnu:$BENCH_PG_DIR/root/usr/lib/postgresql/$ver/lib"
  fi
  printf "  PG %s: " "$ver"
  LD_LIBRARY_PATH="${lib_path}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$bin_dir/postgres" --version
done
