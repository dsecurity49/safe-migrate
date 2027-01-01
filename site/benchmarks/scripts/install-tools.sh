#!/usr/bin/env bash
set -euo pipefail

# Installs benchmarked linter binaries directly into BENCH_TOOLS_DIR
# (default: $HOME/.local/bench-tools) and builds safe-migrate in release mode:
#   - safe-migrate (built from this repo with cargo build --release --locked)
#   - squawk (prebuilt Linux x64 musl binary from GitHub Releases)
#   - eugene (prebuilt Linux x64 musl binary from GitHub Releases)
#   - Node 22 (if system node < 22, downloaded locally for pgfence + migrationpilot)
#   - @flvmnt/pgfence (installed into local npm prefix)
#   - migrationpilot (installed into local npm prefix)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
BENCH_TOOLS_DIR="${BENCH_TOOLS_DIR:-$HOME/.local/bench-tools}"
UA="Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

SQUAWK_VERSION="${SQUAWK_VERSION:-v2.77.0}"
EUGENE_VERSION="${EUGENE_VERSION:-0.8.5}"
NODE22_VERSION="${NODE22_VERSION:-v22.24.0}"
PGFENCE_VERSION="${PGFENCE_VERSION:-0.10.0}"
MIGRATIONPILOT_VERSION="${MIGRATIONPILOT_VERSION:-1.6.4}"

mkdir -p "$BENCH_TOOLS_DIR/bin" "$BENCH_TOOLS_DIR/npm"

echo "=== 1/5 Building safe-migrate (release) ==="
(cd "$REPO_ROOT" && cargo build --release --locked --bin safe-migrate)
ln -sf "$REPO_ROOT/target/release/safe-migrate" "$BENCH_TOOLS_DIR/bin/safe-migrate"

echo "=== 2/5 Installing squawk ($SQUAWK_VERSION) ==="
if [ ! -x "$BENCH_TOOLS_DIR/bin/squawk" ]; then
  curl -fsSL -A "$UA" \
    "https://github.com/sbdchd/squawk/releases/download/${SQUAWK_VERSION}/squawk-linux-musl-x64" \
    -o "$BENCH_TOOLS_DIR/bin/squawk"
  chmod +x "$BENCH_TOOLS_DIR/bin/squawk"
fi

echo "=== 3/5 Installing eugene ($EUGENE_VERSION) ==="
if [ ! -x "$BENCH_TOOLS_DIR/bin/eugene" ]; then
  curl -fsSL -A "$UA" \
    "https://github.com/kaaveland/eugene/releases/download/${EUGENE_VERSION}/eugene-x86_64-unknown-linux-musl" \
    -o "$BENCH_TOOLS_DIR/bin/eugene"
  chmod +x "$BENCH_TOOLS_DIR/bin/eugene"
fi

echo "=== 4/5 Ensuring Node >= 22 ==="
NODE_BIN_DIR=""
if command -v node >/dev/null 2>&1; then
  node_major="$(node -p 'process.versions.node.split(".")[0]')"
  if [ "$node_major" -ge 22 ]; then
    NODE_BIN_DIR="$(dirname "$(command -v node)")"
  fi
fi

if [ -z "$NODE_BIN_DIR" ]; then
  NODE_DIR="$BENCH_TOOLS_DIR/node-${NODE22_VERSION}-linux-x64"
  if [ ! -x "$NODE_DIR/bin/node" ]; then
    echo "Downloading Node.js ${NODE22_VERSION}..."
    curl -fsSL -A "$UA" \
      "https://nodejs.org/dist/${NODE22_VERSION}/node-${NODE22_VERSION}-linux-x64.tar.xz" \
      -o "$BENCH_TOOLS_DIR/node.tar.xz"
    tar -xJf "$BENCH_TOOLS_DIR/node.tar.xz" -C "$BENCH_TOOLS_DIR"
    rm -f "$BENCH_TOOLS_DIR/node.tar.xz"
  fi
  NODE_BIN_DIR="$NODE_DIR/bin"
fi
export PATH="$NODE_BIN_DIR:$BENCH_TOOLS_DIR/npm/node_modules/.bin:$BENCH_TOOLS_DIR/bin:$PATH"

echo "=== 5/5 Installing @flvmnt/pgfence ($PGFENCE_VERSION) & migrationpilot ($MIGRATIONPILOT_VERSION) ==="
if [ ! -x "$BENCH_TOOLS_DIR/npm/node_modules/.bin/pgfence" ] || [ ! -x "$BENCH_TOOLS_DIR/npm/node_modules/.bin/migrationpilot" ]; then
  npm --prefix "$BENCH_TOOLS_DIR/npm" install --no-audit --no-fund \
    "@flvmnt/pgfence@${PGFENCE_VERSION}" \
    "migrationpilot@${MIGRATIONPILOT_VERSION}"
fi

cat > "$BENCH_TOOLS_DIR/bin/pgfence" << EOF
#!/usr/bin/env bash
export PATH="$NODE_BIN_DIR:\$PATH"
export PGFENCE_TELEMETRY=0
export DO_NOT_TRACK=1
exec "$BENCH_TOOLS_DIR/npm/node_modules/.bin/pgfence" "\$@"
EOF
chmod +x "$BENCH_TOOLS_DIR/bin/pgfence"

cat > "$BENCH_TOOLS_DIR/bin/migrationpilot" << EOF
#!/usr/bin/env bash
export PATH="$NODE_BIN_DIR:\$PATH"
export DO_NOT_TRACK=1
exec "$BENCH_TOOLS_DIR/npm/node_modules/.bin/migrationpilot" "\$@"
EOF
chmod +x "$BENCH_TOOLS_DIR/bin/migrationpilot"

echo "=== Installed tool versions ==="
echo "  safe-migrate:   $("$BENCH_TOOLS_DIR/bin/safe-migrate" --version)"
echo "  squawk:         $("$BENCH_TOOLS_DIR/bin/squawk" --version)"
echo "  eugene:         $("$BENCH_TOOLS_DIR/bin/eugene" --version)"
echo "  pgfence:        $("$BENCH_TOOLS_DIR/bin/pgfence" --version)"
echo "  migrationpilot: $("$BENCH_TOOLS_DIR/bin/migrationpilot" --version)"
echo "  node:           $("$NODE_BIN_DIR/node" --version)"
