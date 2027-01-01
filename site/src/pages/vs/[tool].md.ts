import type { APIRoute, GetStaticPaths } from 'astro';
import { absoluteUrl } from '../../lib/paths';

const VS_DOCS: Record<string, string> = {
  squawk: `# safe-migrate vs Squawk

URL: ${absoluteUrl('/vs/squawk/')}

safe-migrate uses Squawk's squawk-syntax Rust parser under the hood, then layers a transactional PostgreSQL 14-19 catalog simulator and encrypted schema cache on top.

- Pick safe-migrate if you want row-count-aware verdicts, cross-object catalog simulation (indexes, views, triggers, FKs, RLS, logical replication), multi-file lint-chain, and config-reviewed overrides.
- Pick Squawk if you want an IDE LSP / VS Code extension with inline quick fixes or stateless syntax checks without syncing a schema baseline.
`,
  atlas: `# safe-migrate vs Atlas

URL: ${absoluteUrl('/vs/atlas/')}

Atlas is a full schema-as-code platform with declarative HCL/SQL diffing and a dev-database runner. safe-migrate is a focused open-source (MIT / Apache-2.0) PostgreSQL linter built around offline encrypted schema snapshots.

- Pick safe-migrate if you want a single static Rust binary with no Docker dev-database containers in CI, real production row counts without prod DB creds in PRs, and open-source rule exemption controls.
- Pick Atlas if you want declarative multi-engine schema diffing (PostgreSQL, MySQL, SQLite, SQL Server) and an integrated migration runner and registry.
`,
  pgfence: `# safe-migrate vs pgfence

URL: ${absoluteUrl('/vs/pgfence/')}

pgfence excels in TypeScript/Node repos with auto-fix patches (--fix), ORM migration extraction (TypeORM, Knex, Kysely, Sequelize), LSP/VS Code support, SARIF output, and live PostgreSQL tracing.

- Pick safe-migrate if you want a single static Rust binary with no Node.js or Docker in CI, PR isolation via encrypted schema cache snapshots, and static PG 14-19 catalog dependency checks without executing SQL.
- Pick pgfence if you want automated SQL rewrites (--fix), ORM extraction, native SARIF/LSP support, or live lock tracing against a PostgreSQL instance.
`,
  migrationpilot: `# safe-migrate vs MigrationPilot

URL: ${absoluteUrl('/vs/migrationpilot/')}

MigrationPilot combines AST rules, auto-fix patches (20 rules), SARIF, a 7-tool MCP server, and in-process PGlite (PG 18) execution. safe-migrate never executes SQL and simulates PG 14-19 DDL against an encrypted snapshot of your production catalog.

- Pick safe-migrate if you need production row counts, indexes, views, triggers, RLS, and logical replication state in PRs without exposing DB credentials, targeting PG 14-19 from one static Rust binary.
- Pick MigrationPilot if you want auto-fix patches, SARIF, a 7-tool MCP server, or live SQL execution in PGlite for dynamic DO $$ / PL/pgSQL blocks.
`,
};

export const getStaticPaths: GetStaticPaths = () => {
  return Object.keys(VS_DOCS).map((tool) => ({ params: { tool } }));
};

export const GET: APIRoute = ({ params }) => {
  const tool = params.tool || '';
  const body = VS_DOCS[tool];
  if (!body) {
    return new Response('Not found', { status: 404 });
  }
  return new Response(body, {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
