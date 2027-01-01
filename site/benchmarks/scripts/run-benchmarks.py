#!/usr/bin/env python3
"""
Reproducible multi-tool, multi-PostgreSQL-version detection benchmark runner.

Runs all benchmarked tools against PostgreSQL 15, 18, and 19 across the entire
corpus in site/benchmarks/cases/manifest.json and writes machine-generated
results to site/benchmarks/results.json.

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
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
BENCH_ROOT = SCRIPT_DIR.parent
MANIFEST_PATH = BENCH_ROOT / "cases" / "manifest.json"
RESULTS_PATH = BENCH_ROOT / "results.json"

TOOLS_BIN = pathlib.Path(os.environ.get("BENCH_TOOLS_DIR", pathlib.Path.home() / ".local/bench-tools")) / "bin"
CACHE_DIR = pathlib.Path(os.environ.get("BENCH_CACHE_DIR", "/tmp/safe-migrate-bench-caches"))

PG_PORTS = {
    15: 55415,
    18: 55418,
    19: 55419,
}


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
        # Normalize to bare version token where possible
        tokens = line.split()
        versions[name] = tokens[-1] if len(tokens) >= 2 and tokens[0].lower() == name.lower() else line
    return versions


def get_pg_server_version(pg_ver: int) -> str:
    port = PG_PORTS[pg_ver]
    rc, out, _, _ = run_cmd(
        ["psql", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", "bench", "-tAc", "SHOW server_version;"],
        timeout=10,
    )
    if rc == 0 and out.strip():
        return out.strip().split()[0]
    return f"{pg_ver}.0"


def sync_safe_migrate_cache(pg_ver: int) -> pathlib.Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = CACHE_DIR / f"pg{pg_ver}.cache"
    url = f"postgres://postgres@127.0.0.1:{PG_PORTS[pg_ver]}/bench"
    rc, out, err, _ = run_cmd(
        [str(TOOLS_BIN / "safe-migrate"), "sync", "--out", str(cache_path), "--no-color"],
        env={"DATABASE_URL": url},
        timeout=30,
    )
    if rc != 0:
        raise RuntimeError(f"safe-migrate sync failed for PG {pg_ver}: {out}\n{err}")
    return cache_path


def eval_safe_migrate_cached(sql_path: pathlib.Path, pg_ver: int, cache_path: pathlib.Path) -> tuple[bool | None, float]:
    rc, out, _, ms = run_cmd(
        [str(TOOLS_BIN / "safe-migrate"), "lint", "-f", str(sql_path), "--cache", str(cache_path), "--json", "--no-color"],
        timeout=15,
    )
    data = extract_json_object(out)
    if data is None:
        return None, ms
    summary = data.get("summary", {})
    flagged = (summary.get("tier1", 0) + summary.get("tier2", 0)) > 0
    return flagged, ms


def eval_safe_migrate_static(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, float]:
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
        return None, ms
    summary = data.get("summary", {})
    flagged = (summary.get("tier1", 0) + summary.get("tier2", 0)) > 0
    return flagged, ms


def eval_squawk(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, float]:
    rc, out, _, ms = run_cmd(
        [str(TOOLS_BIN / "squawk"), "check", "--reporter", "json", "--pg-version", f"{pg_ver}.0", str(sql_path)],
        timeout=15,
    )
    arr = extract_json_array(out)
    if arr is None:
        return None, ms
    return len(arr) > 0, ms


def eval_eugene_lint(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, float]:
    rc, out, _, ms = run_cmd(
        [str(TOOLS_BIN / "eugene"), "lint", "-f", "json", str(sql_path)],
        timeout=15,
    )
    data = extract_json_object(out)
    if data is None:
        return None, ms
    return not bool(data.get("passed_all_checks", True)), ms


def reset_eugene_db(pg_ver: int) -> None:
    port = PG_PORTS[pg_ver]
    run_cmd(
        [
            "psql", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", "postgres",
            "-c", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'bench_eugene' AND pid <> pg_backend_pid();",
        ],
        timeout=10,
    )
    run_cmd(
        ["psql", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", "postgres", "-c", "DROP DATABASE IF EXISTS bench_eugene;"],
        timeout=15,
    )
    run_cmd(
        ["psql", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", "postgres", "-c", "CREATE DATABASE bench_eugene TEMPLATE bench;"],
        timeout=30,
    )


def eval_eugene_trace(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, float]:
    port = PG_PORTS[pg_ver]
    sql_text = sql_path.read_text(encoding="utf-8").upper()
    has_commit = "COMMIT" in sql_text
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
    if has_commit:
        reset_eugene_db(pg_ver)
    data = extract_json_object(out)
    if data is None:
        return None, ms
    return (not bool(data.get("passed_all_checks", True))), ms


def eval_pgfence(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, float]:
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
        return None, ms
    res = data["results"][0]
    checks = res.get("checks", [])
    policies = res.get("policyViolations", [])
    has_risk_check = any(
        c.get("risk") in ("MEDIUM", "HIGH", "CRITICAL") or c.get("adjustedRisk") in ("HIGH", "CRITICAL")
        for c in checks
    )
    has_policy_err = any(p.get("severity") == "error" for p in policies)
    return (has_risk_check or has_policy_err), ms


def eval_migrationpilot(sql_path: pathlib.Path, pg_ver: int) -> tuple[bool | None, float]:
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
        return None, ms
    summary = data.get("summary", {})
    # MigrationPilot's default CI gate (--fail-on critical) blocks on critical violations
    flagged = summary.get("criticalCount", 0) > 0
    return flagged, ms


def compute_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = fn = tn = errors = 0
    total_ms = 0.0
    by_cat: dict[str, dict[str, int]] = {}

    for rec in records:
        cat = rec["category"]
        if cat not in by_cat:
            by_cat[cat] = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "errors": 0}
        total_ms += rec["elapsed_ms"]
        flagged = rec["flagged"]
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
        "f1_pct": f1,
        "avg_ms": round(total_ms / max(len(records), 1), 1),
        "by_category": by_cat,
    }


def run_for_pg_version(pg_ver: int, manifest: list[dict[str, Any]], versions: dict[str, str]) -> dict[str, Any]:
    server_ver = get_pg_server_version(pg_ver)
    cache_path = sync_safe_migrate_cache(pg_ver)
    reset_eugene_db(pg_ver)
    applicable = [c for c in manifest if c["min_pg"] <= pg_ver]
    unsafe_total = sum(1 for c in applicable if c["expected"] == "unsafe")
    safe_total = sum(1 for c in applicable if c["expected"] == "safe")
    print(f"\n=== PostgreSQL {pg_ver} ({server_ver}): {len(applicable)} cases ({unsafe_total} unsafe, {safe_total} safe) ===", flush=True)

    tool_specs = [
        ("safe-migrate (cached)", versions["safe-migrate"], "Schema-cached static", "Tier 1 or Tier 2 verdict (offline cache synced from live PG)", lambda p: eval_safe_migrate_cached(p, pg_ver, cache_path), 8),
        ("safe-migrate (static)", versions["safe-migrate"], "Static no-DB", "Tier 1 or Tier 2 verdict (--no-cache --assume-pg-version)", lambda p: eval_safe_migrate_static(p, pg_ver), 8),
        ("Squawk", versions["squawk"], "Static no-DB", "Any default warning/error diagnostic", lambda p: eval_squawk(p, pg_ver), 8),
        ("Eugene (lint)", versions["eugene"], "Static no-DB", "passed_all_checks == false", lambda p: eval_eugene_lint(p, pg_ver), 8),
        ("Eugene (trace)", versions["eugene"], "Live execution", "passed_all_checks == false (isolated DB clone, rolled back)", lambda p: eval_eugene_trace(p, pg_ver), 1),
        ("pgfence", versions["pgfence"], "DB-size-aware static", "MEDIUM/HIGH/CRITICAL check or policy error (--db-url)", lambda p: eval_pgfence(p, pg_ver), 6),
        ("MigrationPilot", versions["migrationpilot"], "DB-aware static", "criticalCount > 0 (default --fail-on critical with --database-url)", lambda p: eval_migrationpilot(p, pg_ver), 6),
    ]

    tool_rows = []
    for tool_name, tool_ver, g_class, rule_desc, fn, workers in tool_specs:
        t0 = time.perf_counter()

        def _run_one(case: dict[str, Any]) -> dict[str, Any]:
            sql_path = BENCH_ROOT / case["file"]
            flagged, elapsed_ms = fn(sql_path)
            return {
                "id": case["id"],
                "category": case["category"],
                "expected": case["expected"],
                "flagged": flagged,
                "elapsed_ms": elapsed_ms,
            }

        if workers == 1:
            records = [_run_one(c) for c in applicable]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                records = list(ex.map(_run_one, applicable))

        metrics = compute_metrics(records)
        wall_s = round(time.perf_counter() - t0, 1)
        print(
            f"  {tool_name:22s} | TP={metrics['true_positives']:3d} FP={metrics['false_positives']:2d} "
            f"FN={metrics['false_negatives']:3d} TN={metrics['true_negatives']:2d} ERR={metrics['errors']:2d} | "
            f"P={metrics['precision_pct']:5.1f}% R={metrics['recall_pct']:5.1f}% F1={metrics['f1_pct']:5.1f}% | {wall_s}s",
            flush=True,
        )
        tool_rows.append({
            "tool": tool_name,
            "version": tool_ver,
            "guarantee_class": g_class,
            "scoring_rule": rule_desc,
            "wall_seconds": wall_s,
            **metrics,
        })

    return {
        "pg_major": pg_ver,
        "pg_version": server_ver,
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
