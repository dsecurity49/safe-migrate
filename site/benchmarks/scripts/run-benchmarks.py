#!/usr/bin/env python3
"""
Reproducible multi-tool, multi-PostgreSQL-version detection benchmark runner.

Runs all benchmarked tools against PostgreSQL 15, 18, and 19 across the entire
corpus in site/benchmarks/cases/manifest.json and writes machine-generated
results to site/benchmarks/results.json.

Every tool is scored symmetrically under two gates from the same single run:
  1. Blocking-only (each tool's default CI fail gate)
  2. Any-finding (any warning, error, lock check, or policy violation)

Prerequisites:
  1. site/benchmarks/scripts/install-postgres.sh
  2. site/benchmarks/scripts/install-tools.sh
  3. site/benchmarks/scripts/pg-cluster.sh start all
  4. python3 site/benchmarks/scripts/generate-corpus.py
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
BENCH_ROOT = SCRIPT_DIR.parent
MANIFEST_PATH = BENCH_ROOT / "cases" / "manifest.json"
RESULTS_PATH = BENCH_ROOT / "results.json"

TOOLS_BIN = pathlib.Path(os.environ.get("BENCH_TOOLS_DIR", pathlib.Path.home() / ".local/bench-tools")) / "bin"
BENCH_PG_DIR = pathlib.Path(os.environ.get("BENCH_PG_DIR", pathlib.Path.home() / ".local/bench-pg"))
CACHE_DIR = pathlib.Path(os.environ.get("BENCH_CACHE_DIR", "/tmp/safe-migrate-bench-caches"))

PG_PORTS = {
    15: 55415,
    18: 55418,
    19: 55419,
}

_SQL_STRIP_RE = re.compile(
    r"--[^\n]*|/\*.*?\*/|'(?:''|[^'])*'|\$([A-Za-z_][A-Za-z0-9_]*|)\$.*?\$\1\$",
    re.DOTALL,
)
_TXN_END_RE = re.compile(
    r"\b(?:COMMIT|END|ROLLBACK(?!\s+(?:WORK\s+|TRANSACTION\s+)?TO\b))\b",
    re.IGNORECASE,
)


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 20) -> tuple[int, str, str, float]:
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=full_env,
            timeout=timeout,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return proc.returncode, proc.stdout, proc.stderr, elapsed_ms
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return 124, "", "TIMEOUT", elapsed_ms


def resolve_psql_env(pg_ver: int) -> tuple[str, dict[str, str]]:
    """Locate psql matching pg-cluster.sh (system install, $BENCH_PG_DIR, or PATH)."""
    sys_psql = pathlib.Path(f"/usr/lib/postgresql/{pg_ver}/bin/psql")
    if sys_psql.is_file() and os.access(sys_psql, os.X_OK):
        return str(sys_psql), {}

    local_psql = BENCH_PG_DIR / "root" / "usr" / "lib" / "postgresql" / str(pg_ver) / "bin" / "psql"
    if local_psql.is_file() and os.access(local_psql, os.X_OK):
        lib_paths = [
            str(BENCH_PG_DIR / "root" / "usr" / "lib" / "x86_64-linux-gnu"),
            str(BENCH_PG_DIR / "root" / "usr" / "lib" / "postgresql" / str(pg_ver) / "lib"),
        ]
        existing = os.environ.get("LD_LIBRARY_PATH", "")
        if existing:
            lib_paths.append(existing)
        return str(local_psql), {"LD_LIBRARY_PATH": ":".join(lib_paths)}

    path_psql = shutil.which("psql")
    if path_psql:
        return path_psql, {}

    raise RuntimeError(
        f"psql binary not found for PostgreSQL {pg_ver} (checked /usr/lib/postgresql/{pg_ver}/bin, {BENCH_PG_DIR}, and PATH)"
    )


def has_transaction_terminator(sql_text: str) -> bool:
    """Detect COMMIT/END/ROLLBACK outside SQL comments and string literals."""
    stripped = _SQL_STRIP_RE.sub(" ", sql_text)
    return bool(_TXN_END_RE.search(stripped))


def extract_json_object(raw: str) -> dict[str, Any] | None:
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end == -1 or end < start:
        return None
    try:
        return json.loads(raw[start : end + 1])
    except json.JSONDecodeError:
        return None


def extract_json_array(raw: str) -> list[Any] | None:
    start = raw.find("[")
    end = raw.rfind("]")
    if start == -1 or end == -1 or end < start:
        return None
    try:
        return json.loads(raw[start : end + 1])
    except json.JSONDecodeError:
        return None


def get_tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for name in ("safe-migrate", "squawk", "eugene", "pgfence", "migrationpilot"):
        rc, out, err, _ = run_cmd([str(TOOLS_BIN / name), "--version"], timeout=10)
        line = (out or err).strip().splitlines()[0] if (out or err).strip() else "unknown"
        tokens = line.split()
        versions[name] = tokens[-1] if len(tokens) >= 2 and tokens[0].lower() == name.lower() else line
    return versions


def get_pg_server_version(pg_ver: int) -> str:
    port = PG_PORTS[pg_ver]
    psql_bin, psql_env = resolve_psql_env(pg_ver)
    rc, out, err, _ = run_cmd(
        [psql_bin, "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", "bench", "-tAc", "SHOW server_version;"],
        env=psql_env,
        timeout=10,
    )
    if rc != 0 or not out.strip():
        raise RuntimeError(f"Failed to query PG {pg_ver} server_version on port {port}: {err}")
    return out.strip().split()[0]


def sync_safe_migrate_cache(pg_ver: int) -> tuple[pathlib.Path, float]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = CACHE_DIR / f"pg{pg_ver}.cache"
    url = f"postgres://postgres@127.0.0.1:{PG_PORTS[pg_ver]}/bench"
    rc, out, err, sync_ms = run_cmd(
        [str(TOOLS_BIN / "safe-migrate"), "sync", "--out", str(cache_path), "--no-color"],
        env={"DATABASE_URL": url},
        timeout=30,
    )
    if rc != 0:
        raise RuntimeError(f"safe-migrate sync failed for PG {pg_ver}: {out}\n{err}")
    return cache_path, round(sync_ms, 1)


def eval_safe_migrate_cached(
    sql_path: pathlib.Path, pg_ver: int, cache_path: pathlib.Path
) -> tuple[bool | None, bool | None, float]:
    rc, out, _, ms = run_cmd(
        [str(TOOLS_BIN / "safe-migrate"), "lint", "-f", str(sql_path), "--cache", str(cache_path), "--json", "--no-color"],
        timeout=15,
    )
    data = extract_json_object(out)
    if data is None:
        return None, None, ms
    summary = data.get("summary", {})
    blocking = data.get("verdict") == "HALT" or summary.get("tier1", 0) > 0
    any_finding = summary.get("total", 0) > 0
    return blocking, any_finding, ms


def eval_safe_migrate_static(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, bool | None, float]:
    rc, out, _, ms = run_cmd(
        [
            str(TOOLS_BIN / "safe-migrate"),
            "lint",
            "-f",
            str(sql_path),
            "--no-cache",
            "--assume-pg-version",
            str(pg_ver * 10000),
            "--json",
            "--no-color",
        ],
        timeout=15,
    )
    data = extract_json_object(out)
    if data is None:
        return None, None, ms
    summary = data.get("summary", {})
    blocking = data.get("verdict") == "HALT" or summary.get("tier1", 0) > 0
    any_finding = summary.get("total", 0) > 0
    return blocking, any_finding, ms


def eval_squawk(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, bool | None, float]:
    rc, out, _, ms = run_cmd(
        [str(TOOLS_BIN / "squawk"), "check", "--reporter", "json", "--pg-version", f"{pg_ver}.0", str(sql_path)],
        timeout=15,
    )
    arr = extract_json_array(out)
    if arr is None:
        return None, None, ms
    flagged = len(arr) > 0
    return flagged, flagged, ms


def eval_eugene_lint(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, bool | None, float]:
    rc, out, _, ms = run_cmd(
        [str(TOOLS_BIN / "eugene"), "lint", "-f", "json", str(sql_path)],
        timeout=15,
    )
    data = extract_json_object(out)
    if data is None:
        return None, None, ms
    flagged = not bool(data.get("passed_all_checks", True))
    return flagged, flagged, ms


def reset_eugene_db(pg_ver: int) -> None:
    port = PG_PORTS[pg_ver]
    psql_bin, psql_env = resolve_psql_env(pg_ver)
    steps = [
        (
            "terminate connections",
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'bench_eugene' AND pid <> pg_backend_pid();",
            10,
        ),
        ("drop bench_eugene", "DROP DATABASE IF EXISTS bench_eugene;", 15),
        ("create bench_eugene", "CREATE DATABASE bench_eugene TEMPLATE bench;", 30),
    ]
    for label, sql, timeout in steps:
        rc, out, err, _ = run_cmd(
            [psql_bin, "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql],
            env=psql_env,
            timeout=timeout,
        )
        if rc != 0:
            raise RuntimeError(f"reset_eugene_db({pg_ver}) failed at '{label}' (rc={rc}): {out}\n{err}")


def eval_eugene_trace(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, bool | None, float]:
    port = PG_PORTS[pg_ver]
    needs_reset = has_transaction_terminator(sql_path.read_text(encoding="utf-8"))
    rc, out, _, ms = run_cmd(
        [
            str(TOOLS_BIN / "eugene"),
            "trace",
            "--disable-temporary",
            "-H",
            "127.0.0.1",
            "-p",
            str(port),
            "-U",
            "postgres",
            "-d",
            "bench_eugene",
            "-f",
            "json",
            str(sql_path),
        ],
        env={"PGPASS": "postgres"},
        timeout=15,
    )
    if needs_reset:
        reset_eugene_db(pg_ver)
    data = extract_json_object(out)
    if data is None:
        return None, None, ms
    flagged = not bool(data.get("passed_all_checks", True))
    return flagged, flagged, ms


def eval_pgfence(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, bool | None, float]:
    url = f"postgres://postgres@127.0.0.1:{PG_PORTS[pg_ver]}/bench"
    rc, out, _, ms = run_cmd(
        [
            str(TOOLS_BIN / "pgfence"),
            "analyze",
            "--format",
            "sql",
            "--output",
            "json",
            "--min-pg-version",
            str(pg_ver),
            "--db-url",
            url,
            str(sql_path),
        ],
        env={"PGFENCE_TELEMETRY": "0", "DO_NOT_TRACK": "1"},
        timeout=20,
    )
    data = extract_json_object(out)
    if data is None or not data.get("results"):
        return None, None, ms
    res = data["results"][0]
    checks = res.get("checks", [])
    policies = res.get("policyViolations", [])
    # Blocking matches pgfence --ci default (--max-risk high) or policy error.
    blocking = (
        res.get("maxRisk") in ("HIGH", "CRITICAL")
        or any(c.get("risk") in ("HIGH", "CRITICAL") or c.get("adjustedRisk") in ("HIGH", "CRITICAL") for c in checks)
        or any(p.get("severity") == "error" for p in policies)
    )
    any_finding = len(checks) > 0 or len(policies) > 0
    return blocking, any_finding, ms


def eval_migrationpilot(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, bool | None, float]:
    url = f"postgres://postgres@127.0.0.1:{PG_PORTS[pg_ver]}/bench"
    rc, out, _, ms = run_cmd(
        [
            str(TOOLS_BIN / "migrationpilot"),
            "analyze",
            "--pg-version",
            str(pg_ver),
            "--format",
            "json",
            "--database-url",
            url,
            "--no-config",
            str(sql_path),
        ],
        env={"DO_NOT_TRACK": "1"},
        timeout=20,
    )
    data = extract_json_object(out)
    if data is None:
        return None, None, ms
    summary = data.get("summary", {})
    blocking = summary.get("criticalCount", 0) > 0
    any_finding = summary.get("totalViolations", 0) > 0
    return blocking, any_finding, ms


def compute_metrics(records: list[dict[str, Any]], flag_key: str, total_unsafe: int) -> dict[str, Any]:
    tp = fp = fn = tn = errors = 0
    total_ms = 0.0
    by_cat: dict[str, dict[str, int]] = {}

    for rec in records:
        cat = rec["category"]
        if cat not in by_cat:
            by_cat[cat] = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "errors": 0}
        total_ms += rec["elapsed_ms"]
        flagged = rec[flag_key]
        expected = rec["expected"]
        if flagged is None:
            errors += 1
            by_cat[cat]["errors"] += 1
        elif expected == "unsafe":
            if flagged:
                tp += 1
                by_cat[cat]["tp"] += 1
            else:
                fn += 1
                by_cat[cat]["fn"] += 1
        else:
            if flagged:
                fp += 1
                by_cat[cat]["fp"] += 1
            else:
                tn += 1
                by_cat[cat]["tn"] += 1

    precision = round((tp / (tp + fp)) * 100.0, 1) if (tp + fp) > 0 else 0.0
    recall = round((tp / (tp + fn)) * 100.0, 1) if (tp + fn) > 0 else 0.0
    corpus_recall = round((tp / total_unsafe) * 100.0, 1) if total_unsafe > 0 else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 1) if (precision + recall) > 0 else 0.0
    evaluated = tp + fp + fn + tn
    return {
        "evaluated": evaluated,
        "errors": errors,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "precision_pct": precision,
        "recall_pct": recall,
        "corpus_recall_pct": corpus_recall,
        "f1_pct": f1,
        "avg_ms": round(total_ms / max(len(records), 1), 1),
        "by_category": by_cat,
    }


def run_for_pg_version(pg_ver: int, manifest: list[dict[str, Any]], versions: dict[str, str]) -> dict[str, Any]:
    server_ver = get_pg_server_version(pg_ver)
    cache_path, sync_ms = sync_safe_migrate_cache(pg_ver)
    reset_eugene_db(pg_ver)
    applicable = [c for c in manifest if c["min_pg"] <= pg_ver]
    unsafe_total = sum(1 for c in applicable if c["expected"] == "unsafe")
    safe_total = sum(1 for c in applicable if c["expected"] == "safe")
    print(
        f"\n=== PostgreSQL {pg_ver} ({server_ver}): {len(applicable)} cases ({unsafe_total} unsafe, {safe_total} safe, sync={sync_ms}ms) ===",
        flush=True,
    )

    tool_specs = [
        (
            "safe-migrate (cached)",
            versions["safe-migrate"],
            "Schema-cached static",
            "verdict == HALT (Tier 1 blocking; default CI exit 2)",
            "summary.total > 0 (Tier 1, Tier 2, or Tier 3)",
            lambda p: eval_safe_migrate_cached(p, pg_ver, cache_path),
            8,
        ),
        (
            "safe-migrate (static)",
            versions["safe-migrate"],
            "Static no-DB",
            "verdict == HALT (Tier 1 blocking; --no-cache --assume-pg-version)",
            "summary.total > 0 (Tier 1, Tier 2, or Tier 3)",
            lambda p: eval_safe_migrate_static(p, pg_ver),
            8,
        ),
        (
            "Squawk",
            versions["squawk"],
            "Static no-DB",
            "Any default diagnostic (Squawk exits non-zero on any warning/error)",
            "Any default diagnostic",
            lambda p: eval_squawk(p, pg_ver),
            8,
        ),
        (
            "Eugene (lint)",
            versions["eugene"],
            "Static no-DB",
            "passed_all_checks == false",
            "passed_all_checks == false",
            lambda p: eval_eugene_lint(p, pg_ver),
            8,
        ),
        (
            "Eugene (trace)",
            versions["eugene"],
            "Live execution",
            "passed_all_checks == false (isolated DB clone, rolled back)",
            "passed_all_checks == false (isolated DB clone, rolled back)",
            lambda p: eval_eugene_trace(p, pg_ver),
            1,
        ),
        (
            "pgfence",
            versions["pgfence"],
            "DB-size-aware static",
            "HIGH/CRITICAL risk or policy error (matches --ci --max-risk high)",
            "Any lock check or policy warning/error (--db-url)",
            lambda p: eval_pgfence(p, pg_ver),
            6,
        ),
        (
            "MigrationPilot",
            versions["migrationpilot"],
            "DB-aware static",
            "criticalCount > 0 (default --fail-on critical with --database-url)",
            "totalViolations > 0 (criticalCount + warningCount; --fail-on warning)",
            lambda p: eval_migrationpilot(p, pg_ver),
            6,
        ),
    ]

    tool_rows = []
    for tool_name, tool_ver, g_class, blocking_rule, any_rule, fn, workers in tool_specs:
        t0 = time.perf_counter()

        def _run_one(case: dict[str, Any]) -> dict[str, Any]:
            sql_path = BENCH_ROOT / case["file"]
            blocking, any_finding, elapsed_ms = fn(sql_path)
            return {
                "id": case["id"],
                "category": case["category"],
                "expected": case["expected"],
                "blocking": blocking,
                "any_finding": any_finding,
                "elapsed_ms": elapsed_ms,
            }

        if workers == 1:
            records = [_run_one(c) for c in applicable]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                records = list(ex.map(_run_one, applicable))

        blocking_metrics = compute_metrics(records, "blocking", unsafe_total)
        any_metrics = compute_metrics(records, "any_finding", unsafe_total)
        wall_s = round(time.perf_counter() - t0, 1)
        print(
            f"  {tool_name:22s} | BLOCK P={blocking_metrics['precision_pct']:5.1f}% R={blocking_metrics['recall_pct']:5.1f}% "
            f"F1={blocking_metrics['f1_pct']:5.1f}% | ANY P={any_metrics['precision_pct']:5.1f}% "
            f"R={any_metrics['recall_pct']:5.1f}% F1={any_metrics['f1_pct']:5.1f}% | ERR={blocking_metrics['errors']:2d} | {wall_s}s",
            flush=True,
        )
        tool_rows.append({
            "tool": tool_name,
            "version": tool_ver,
            "guarantee_class": g_class,
            "scoring_rule": blocking_rule,
            "any_finding_scoring_rule": any_rule,
            "wall_seconds": wall_s,
            **blocking_metrics,
            "any_finding": any_metrics,
        })

    return {
        "pg_major": pg_ver,
        "pg_version": server_ver,
        "sync_ms": sync_ms,
        "total_cases": len(applicable),
        "unsafe_cases": unsafe_total,
        "safe_cases": safe_total,
        "tools": tool_rows,
    }


def main() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    versions = get_tool_versions()
    print("Tool versions:", json.dumps(versions, indent=2), flush=True)

    pg_versions_arg = sys.argv[1:]
    target_pgs = [int(v) for v in pg_versions_arg] if pg_versions_arg else [15, 18, 19]

    runs = []
    for pg_ver in target_pgs:
        runs.append(run_for_pg_version(pg_ver, manifest, versions))

    # Keep PG 18 as the top-level summary default while publishing all 3 full runs
    default_run = next((r for r in runs if r["pg_major"] == 18), runs[-1])
    output = {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_total_cases": len(manifest),
        "pg_version": default_run["pg_version"],
        "total_cases": default_run["total_cases"],
        "tool_versions": versions,
        "tools": default_run["tools"],
        "by_pg_version": runs,
    }

    RESULTS_PATH.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {RESULTS_PATH}", flush=True)


if __name__ == "__main__":
    main()
