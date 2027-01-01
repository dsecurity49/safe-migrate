import type { APIRoute } from 'astro';
import { loadBenchmarkResults } from '../lib/action-meta';
import { absoluteUrl } from '../lib/paths';

export const GET: APIRoute = () => {
  const results = loadBenchmarkResults();
  const latestRun = results?.by_pg_version.at(-1);

  const benchLines: string[] = [];
  if (results && latestRun) {
    benchLines.push(
      `## ${results.corpus_total_cases}-Case Benchmark Summary (PostgreSQL ${latestRun.pg_version})`,
      '',
      `Full PG 15, 18, and 19 tables and methodology: ${absoluteUrl('/benchmarks/')}`,
      '',
      'Metrics: P (Precision) = TP / (TP + FP), R (Recall) = TP / (TP + FN), F1 = harmonic mean of P and R, Err = parse/execution errors. Block = default CI fail gate; Any = warnings and advisories included.',
      '',
      '| Tool | Class | Err | Block P | Block R | Block F1 | Any F1 | Wall |',
      '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
      ...latestRun.tools.map(
        (r) =>
          `| ${r.tool} ${r.version} | ${r.guarantee_class} | ${r.errors} | ${r.precision_pct.toFixed(1)}% | ${r.recall_pct.toFixed(1)}% | ${r.f1_pct.toFixed(1)}% | ${r.any_finding.f1_pct.toFixed(1)}% | ${r.wall_seconds.toFixed(1)}s |`
      ),
      ''
    );
  }

  const md = `# How safe-migrate Compares

URL: ${absoluteUrl('/compare/')}

${benchLines.join('\n')}## Capability Matrix

| Capability | safe-migrate | Squawk | Eugene | pgfence | MigrationPilot |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Runtime | Single Rust binary | Rust binary + npm | Single Rust binary | Node / TypeScript | Node + PGlite (PG 18) |
| Real schema without prod DB in PRs | Yes (encrypted cache) | No (AST only) | Optional live PG trace | Optional live PG trace | Optional live PG / PGlite |
| Transactional simulation | PG 14-19, savepoints, pg_depend | Single-file AST | AST + live pg_locks trace | AST + live trace | AST + PGlite execution |
| Auto-fix patches | No (text recipes only) | Yes (quick fixes) | No | Yes (--fix) | Yes (20 rules) |
| IDE LSP / MCP / SARIF | CLI, TUI, JSON v3, Markdown | LSP / VS Code | CLI, JSON, Markdown | LSP, VS Code, SARIF | 7-tool MCP, SARIF |

## Tool-by-Tool Breakdowns
- [safe-migrate vs Squawk](${absoluteUrl('/vs/squawk/')})
- [safe-migrate vs Eugene](${absoluteUrl('/vs/eugene/')})
- [safe-migrate vs pgfence](${absoluteUrl('/vs/pgfence/')})
- [safe-migrate vs MigrationPilot](${absoluteUrl('/vs/migrationpilot/')})
- [safe-migrate vs Atlas](${absoluteUrl('/vs/atlas/')})

## Where safe-migrate fits best
- Row-count-aware PR checks without putting production database credentials in PR jobs.
- PG 14-19 transactional catalog simulation (views, triggers, foreign keys, RLS policies, logical replication, partitioned tables) in one static Rust binary.
- Inline ignore comments off by default so exemptions appear in safe-migrate.toml PR diffs.

## Where other tools are stronger today
- Auto-fix SQL patches: Squawk, pgfence (--fix), and MigrationPilot.
- Live SQL execution for dynamic DO $$ / PL/pgSQL blocks: MigrationPilot (PGlite), Eugene trace, and pgfence trace.
- IDE LSP, MCP servers, and GitHub Code Scanning SARIF output: Squawk, pgfence, and MigrationPilot.
`;

  return new Response(md, {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
