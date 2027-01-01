import type { APIRoute, GetStaticPaths } from 'astro';
import { loadBenchmarkResults } from '../../lib/action-meta';
import { absoluteUrl } from '../../lib/paths';

function headToHeadTable(toolNames: string[]): string {
  const results = loadBenchmarkResults();
  if (!results) return '';
  const selected = new Set(['safe-migrate (cached)', 'safe-migrate (static)', ...toolNames]);
  const rows: string[] = [
    `## Benchmark Results (PG 15, 18, 19)`,
    '',
    `Full 300-case benchmark tables: ${absoluteUrl('/benchmarks/')}`,
    '',
    'Metrics: P (Precision) = TP / (TP + FP), R (Recall) = TP / (TP + FN), F1 = harmonic mean of P and R, Err = parse/execution errors. Block = default CI fail gate; Any = warnings and advisories included.',
    '',
    '| PG | Tool | Err | Block P | Block R | Block F1 | Any F1 | Wall |',
    '| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
  ];
  for (const run of results.by_pg_version) {
    for (const r of run.tools) {
      if (!selected.has(r.tool)) continue;
      rows.push(
        `| ${run.pg_major} | ${r.tool} ${r.version} | ${r.errors} | ${r.precision_pct.toFixed(1)}% | ${r.recall_pct.toFixed(1)}% | ${r.f1_pct.toFixed(1)}% | ${r.any_finding.f1_pct.toFixed(1)}% | ${r.wall_seconds.toFixed(1)}s |`
      );
    }
  }
  return `\n${rows.join('\n')}\n`;
}

function buildVsDocs(): Record<string, string> {
  return {
    squawk: `# safe-migrate vs Squawk

URL: ${absoluteUrl('/vs/squawk/')}

safe-migrate uses Squawk's squawk-syntax Rust parser under the hood, then layers a transactional PostgreSQL 14-19 catalog simulator and encrypted schema cache on top.
${headToHeadTable(['Squawk'])}
- Pick safe-migrate if you want row-count-aware verdicts, cross-object catalog simulation (indexes, views, triggers, FKs, RLS, logical replication), multi-file lint-chain, and config-reviewed overrides.
- Pick Squawk if you want an IDE LSP / VS Code extension with inline quick fixes or stateless syntax checks without syncing a schema baseline.
`,
    eugene: `# safe-migrate vs Eugene

URL: ${absoluteUrl('/vs/eugene/')}

Eugene is a Rust PostgreSQL migration checker with fast static lint mode and live pg_locks trace mode. safe-migrate stays offline in PRs by simulating PG 14-19 locks against an encrypted snapshot of your schema and row counts.
${headToHeadTable(['Eugene (lint)', 'Eugene (trace)'])}
- Pick safe-migrate if you want row-count-aware PR checks without a live Postgres container in CI, non-transactional SQL coverage (CONCURRENTLY, VACUUM), and broader PG 14-19 catalog checks.
- Pick Eugene if you already run an ephemeral Postgres instance in CI and want runtime pg_locks tracing for transactional migrations.
`,
    atlas: `# safe-migrate vs Atlas

URL: ${absoluteUrl('/vs/atlas/')}

Atlas is a full schema-as-code platform with declarative HCL/SQL diffing and a dev-database runner. safe-migrate is a focused open-source (MIT / Apache-2.0) PostgreSQL linter built around offline encrypted schema snapshots.

Atlas runs lint checks inside its dev-database workflow (atlas migrate lint) rather than as a standalone SQL-file linter, so it is not included in the 300-case SQL linter benchmark (${absoluteUrl('/benchmarks/')}).

- Pick safe-migrate if you want a single static Rust binary with no Docker dev-database containers in CI, real production row counts without prod DB creds in PRs, and open-source rule exemption controls.
- Pick Atlas if you want declarative multi-engine schema diffing (PostgreSQL, MySQL, SQLite, SQL Server) and an integrated migration runner and registry.
`,
    pgfence: `# safe-migrate vs pgfence

URL: ${absoluteUrl('/vs/pgfence/')}

pgfence excels in TypeScript/Node repos with auto-fix patches (--fix), ORM migration extraction (TypeORM, Knex, Kysely, Sequelize), LSP/VS Code support, SARIF output, and live PostgreSQL tracing.
${headToHeadTable(['pgfence'])}
- Pick safe-migrate if you want a single static Rust binary with no Node.js or Docker in CI, PR isolation via encrypted schema cache snapshots, and static PG 14-19 catalog dependency checks without executing SQL.
- Pick pgfence if you want automated SQL rewrites (--fix), ORM extraction, native SARIF/LSP support, or live lock tracing against a PostgreSQL instance.
`,
    migrationpilot: `# safe-migrate vs MigrationPilot

URL: ${absoluteUrl('/vs/migrationpilot/')}

MigrationPilot combines AST rules, auto-fix patches (20 rules), SARIF, a 7-tool MCP server, and in-process PGlite (PG 18) execution. safe-migrate never executes SQL and simulates PG 14-19 DDL against an encrypted snapshot of your production catalog.
${headToHeadTable(['MigrationPilot'])}
- Pick safe-migrate if you need production row counts, indexes, views, triggers, RLS, and logical replication state in PRs without exposing DB credentials, targeting PG 14-19 from one static Rust binary.
- Pick MigrationPilot if you want auto-fix patches, SARIF, a 7-tool MCP server, or live SQL execution in PGlite for dynamic DO $$ / PL/pgSQL blocks.
`,
  };
}

export const getStaticPaths: GetStaticPaths = () => {
  return Object.keys(buildVsDocs()).map((tool) => ({ params: { tool } }));
};

export const GET: APIRoute = ({ params }) => {
  const tool = params.tool || '';
  const body = buildVsDocs()[tool];
  if (!body) {
    return new Response('Not found', { status: 404 });
  }
  return new Response(body, {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
