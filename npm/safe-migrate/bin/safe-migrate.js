#!/usr/bin/env node
"use strict";

const childProcess = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function detectLinuxLibc() {
  if (typeof process.report === "object" && process.report !== null) {
    try {
      const report = process.report.getReport();
      if (report && report.header && report.header.glibcVersionRuntime) {
        return "glibc";
      }
    } catch {
      // Fall through to filesystem heuristic below.
    }
  }

  if (fs.existsSync("/etc/alpine-release")) {
    return "musl";
  }

  for (const dir of ["/lib", "/usr/lib"]) {
    try {
      const entries = fs.readdirSync(dir);
      if (entries.some((name) => name.startsWith("ld-musl-"))) {
        return "musl";
      }
    } catch {
      // Ignore unreadable system library directories.
    }
  }

  return "glibc";
}

function candidatePackages(platform, arch, libc) {
  if (platform === "darwin" && arch === "arm64") {
    return ["@safe-migrate/cli-darwin-arm64", "@safe-migrate/cli-darwin-x64"];
  }
  if (platform === "darwin" && arch === "x64") {
    return ["@safe-migrate/cli-darwin-x64"];
  }
  if (platform === "win32" && arch === "x64") {
    return ["@safe-migrate/cli-win32-x64-msvc"];
  }
  if (platform === "linux" && arch === "x64") {
    return libc === "musl"
      ? ["@safe-migrate/cli-linux-x64-musl"]
      : ["@safe-migrate/cli-linux-x64-gnu", "@safe-migrate/cli-linux-x64-musl"];
  }
  if (platform === "linux" && arch === "arm64") {
    return libc === "musl"
      ? ["@safe-migrate/cli-linux-arm64-musl"]
      : ["@safe-migrate/cli-linux-arm64-gnu", "@safe-migrate/cli-linux-arm64-musl"];
  }
  return [];
}

function resolveBinaryPath() {
  const override = process.env.SAFE_MIGRATE_BINARY_PATH;
  if (override && override.trim().length > 0) {
    const resolved = override.trim();
    if (!fs.existsSync(resolved)) {
      process.stderr.write(
        `safe-migrate: SAFE_MIGRATE_BINARY_PATH does not exist: ${resolved}\n`
      );
      process.exit(1);
    }
    return resolved;
  }

  const platform = process.platform;
  const arch = process.arch;
  const libc = platform === "linux" ? detectLinuxLibc() : null;
  const binaryName = platform === "win32" ? "safe-migrate.exe" : "safe-migrate";
  const candidates = candidatePackages(platform, arch, libc);

  for (const pkgName of candidates) {
    try {
      const pkgJsonPath = require.resolve(`${pkgName}/package.json`);
      const candidatePath = path.join(path.dirname(pkgJsonPath), "bin", binaryName);
      if (fs.existsSync(candidatePath)) {
        return candidatePath;
      }
    } catch {
      // Try next candidate package.
    }
  }

  const targetDesc = libc ? `${platform}-${arch}-${libc}` : `${platform}-${arch}`;
  const expected = candidates.length > 0 ? candidates.join(" or ") : "(unsupported platform)";
  process.stderr.write(
    [
      `safe-migrate: could not locate a prebuilt native binary for ${targetDesc}.`,
      `Expected optional dependency: ${expected}.`,
      "If you installed with --no-optional or --omit=optional, reinstall with optional dependencies enabled,",
      "set SAFE_MIGRATE_BINARY_PATH to a local binary, or install via `cargo install safe-migrate` / GitHub Releases.",
      "",
    ].join("\n")
  );
  process.exit(1);
}

function main() {
  const binaryPath = resolveBinaryPath();
  const child = childProcess.spawn(binaryPath, process.argv.slice(2), {
    stdio: "inherit",
  });

  const forwardedSignals = process.platform === "win32"
    ? ["SIGINT", "SIGTERM"]
    : ["SIGINT", "SIGTERM", "SIGHUP"];
  const handlers = new Map();
  for (const sig of forwardedSignals) {
    const handler = () => {
      try {
        child.kill(sig);
      } catch {
        // Child may already have exited.
      }
    };
    handlers.set(sig, handler);
    process.on(sig, handler);
  }

  const cleanup = () => {
    for (const [sig, handler] of handlers.entries()) {
      process.removeListener(sig, handler);
    }
  };

  child.on("error", (err) => {
    cleanup();
    process.stderr.write(
      `safe-migrate: failed to execute ${binaryPath}: ${err.message}\n`
    );
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    cleanup();
    if (signal) {
      try {
        process.kill(process.pid, signal);
      } catch {
        process.exit(1);
      }
      return;
    }
    process.exit(typeof code === "number" ? code : 1);
  });
}

main();
