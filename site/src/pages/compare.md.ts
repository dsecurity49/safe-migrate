import type { APIRoute } from 'astro';
import { absoluteUrl } from '../lib/paths';

export const GET: APIRoute = () => {
  const md = `# How safe-migrate Compares

URL: ${absoluteUrl('/compare/')}

| Capability | safe-migrate | Squawk | pgfence | MigrationPilot |
| :--- | :--- | :--- | :--- | :--- |
| Runtime | Single Rust binary | Rust binary + npm | Node / TypeScript | Node + PGlite (PG 18) |
| Real schema without prod DB in PRs | Yes (encrypted cache) | No (AST only) | Optional live PG trace | Optional live PG / PGlite |
| Transactional simulation | PG 14-19, savepoints, pg_depend | Single-file AST | AST + live trace | AST + PGlite execution |
| Auto-fix patches | No (text recipes only) | Yes (quick fixes) | Yes (--fix) | Yes (20 rules) |
| IDE LSP / MCP / SARIF | CLI, TUI, JSON v3, Markdown | LSP / VS Code | LSP, VS Code, SARIF | 7-tool MCP, SARIF |

## Where safe-migrate fits best
- Row-count-aware PR checks without putting production database credentials in PR jobs.
- PG 14-19 transactional catalog simulation (views, triggers, foreign keys, RLS policies, logical replication, partitioned tables) in one static Rust binary.
- Inline ignore comments off by default so exemptions appear in safe-migrate.toml PR diffs.

## Where other tools are stronger today
- Auto-fix SQL patches: Squawk, pgfence (--fix), and MigrationPilot.
- Live SQL execution for dynamic DO $$ / PL/pgSQL blocks: MigrationPilot (PGlite) and pgfence trace.
- IDE LSP, MCP servers, and GitHub Code Scanning SARIF output: Squawk, pgfence, and MigrationPilot.
`;

  return new Response(md, {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
