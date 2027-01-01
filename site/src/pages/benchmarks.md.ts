import type { APIRoute } from 'astro';
import { loadBenchmarkResults } from '../lib/action-meta';
import { REPO_URL } from '../lib/paths';

export const GET: APIRoute = () => {
  const results = loadBenchmarkResults();
  const lines: string[] = [
    '# Open Detection Benchmarks',
    '',
    `Corpus: ${REPO_URL}/tree/main/site/benchmarks`,
    '',
  ];

  if (results) {
    lines.push(
      `Generated: ${results.generated_at} | Total corpus: ${results.corpus_total_cases} unique SQL cases | PostgreSQL: ${results.by_pg_version.map((r) => r.pg_version).join(', ')}`,
      '',
      'Metrics: P (Precision) = TP / (TP + FP), R (Recall) = TP / (TP + FN), F1 = harmonic mean of P and R, Err = parse/execution errors. Block = default CI fail gate; Any = warnings and advisories included.',
      ''
    );

    for (const run of results.by_pg_version) {
      lines.push(
        `## PostgreSQL ${run.pg_major} (${run.pg_version} - ${run.total_cases} cases: ${run.unsafe_cases} unsafe, ${run.safe_cases} safe; safe-migrate sync ${run.sync_ms.toFixed(1)}ms)`,
        '',
        '| Tool | Version | Class | Err | Block P | Block R | Block F1 | Any P | Any R | Any F1 | Wall |',
        '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |'
      );
      for (const row of run.tools) {
        lines.push(
          `| ${row.tool} | ${row.version} | ${row.guarantee_class} | ${row.errors} | ${row.precision_pct.toFixed(1)}% | ${row.recall_pct.toFixed(1)}% | ${row.f1_pct.toFixed(1)}% | ${row.any_finding.precision_pct.toFixed(1)}% | ${row.any_finding.recall_pct.toFixed(1)}% | ${row.any_finding.f1_pct.toFixed(1)}% | ${row.wall_seconds.toFixed(1)}s |`
        );
      }
      lines.push('');
    }
  }

  lines.push(
    '## Methodology & Honest Caveats',
    '',
    '- **Same schema, three real servers:** All tools run against `seed/schema.sql` (~700k rows across 11 tables, partitioned `events`, views, materialized views, triggers, RLS, and logical replication publications) on PostgreSQL 15.20, 18.7, and 19.0. All 300 SQL cases are unique (204 unsafe, 96 safe).',
    '- **Blocking-only (default CI gate):** `safe-migrate` `verdict == HALT` (Tier 1 only); `pgfence` `HIGH`/`CRITICAL` risk or policy error (`--ci --max-risk high`); `MigrationPilot` `criticalCount > 0` (`--fail-on critical`); `Squawk` any default diagnostic; `Eugene` `passed_all_checks == false`.',
    '- **Any-finding (warnings + errors):** `safe-migrate` `summary.total > 0` (Tier 1/2/3); `pgfence` any lock check or policy warning/error; `MigrationPilot` `totalViolations > 0` (`--fail-on warning`); `Squawk` and `Eugene` unchanged.',
    '- **Timing and DB connections:** `safe-migrate (cached)` wall time measures offline linting and excludes the one-time `safe-migrate sync` step (shown per PG version above). `pgfence` and `MigrationPilot` reconnect per file via `--db-url` / `--database-url` (MigrationPilot `--offline` disables `--database-url`, so it runs in DB-aware mode without `--offline`). `Eugene (trace)` runs on an isolated clone reset after transaction-terminating statements.',
    '- **Parse and execution errors (`Err`):** Excluded from evaluated `Recall` (`TP / (TP + FN)`); corpus-wide recall (`TP / unsafe_cases`) is also recorded in `site/benchmarks/results.json`. `Eugene (trace)` logs 61-62 errors on non-transactional SQL (`CONCURRENTLY`, `VACUUM`, `DROP DATABASE`), and `Eugene (lint)` logs 1 error on PG 19; `MigrationPilot` logs 4 parser errors on PG 18 and 6 on PG 19 for newer syntax.',
    '- **False-positive trade-offs:** `safe-migrate (static)` intentionally emits Tier 2 warnings rather than `HALT` without a cache; `safe-migrate (cached)` flags `ADD COLUMN` on published tables (`orders`, `payments`) under Any-finding; `pgfence` emits policy warnings (`missing-application-name`, `missing-idle-timeout`); `Squawk` flags safe `CREATE INDEX CONCURRENTLY` controls without `IF NOT EXISTS` (`prefer-robust-stmts`), while `safe-migrate` and `pgfence` flag `CONCURRENTLY IF NOT EXISTS` as unsafe for masking `INVALID` indexes.',
    '',
    '## Reproduction',
    '',
    '1. `./site/benchmarks/scripts/install-postgres.sh`',
    '2. `./site/benchmarks/scripts/install-tools.sh`',
    '3. `./site/benchmarks/scripts/pg-cluster.sh start all`',
    '4. `python3 ./site/benchmarks/scripts/run-benchmarks.py 15 18 19`',
    '5. `./site/benchmarks/scripts/pg-cluster.sh stop all`',
    ''
  );

  return new Response(lines.join('\n'), {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
