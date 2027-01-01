import type { APIRoute } from 'astro';
import fs from 'node:fs';
import path from 'node:path';
import { absoluteUrl } from '../lib/paths';

interface RulesCatalog {
  counts: {
    total: number;
    default_enabled: number;
    opt_in: number;
    secondary: number;
  };
  rules: Array<{
    id: string;
    title: string;
    summary: string;
    default_tier: string;
    default_enabled: boolean;
  }>;
}

export const GET: APIRoute = () => {
  const catalog = JSON.parse(
    fs.readFileSync(
      path.resolve(process.cwd(), 'src', 'data', 'rules-catalog.json'),
      'utf8'
    )
  ) as RulesCatalog;

  const baseUrl = absoluteUrl('/');

  const lines: string[] = [
    '# safe-migrate',
    '',
    `Base URL: ${baseUrl}`,
    '',
    '> PostgreSQL 14-19 migration linter and transactional catalog simulator distributed as a single static Rust binary (MIT / Apache-2.0). Checks SQL migrations offline against an XChaCha20-Poly1305 encrypted snapshot of your schema and row counts with zero Docker and zero production credentials in pull requests.',
    '',
    '## Core Guides',
    '',
    'Setup walkthroughs for GitHub Actions CI, local CLI and coding agent hooks, framework presets, configuration, and security architecture.',
    '',
    '- [GitHub Actions & CI Setup](guides/ci-setup.md): 15-second preview, private repo cache, split zero-trust encrypted baseline sync, least-privilege PostgreSQL grants, and full action.yml reference.',
    '- [Local Workflow & AI Agents](guides/local-and-ai-agents.md): Local auto_sync, interactive TUI, lint-chain, and verified fail-open hooks for Claude Code, Cursor, GitHub Copilot, and AGENTS.md.',
    '- [Frameworks & Migration Layouts](guides/frameworks.md): All 11 framework presets and 7 auto-detected directory layouts.',
    '- [Configuration & Exit Codes](guides/configuration.md): safe-migrate.toml keys, exit code contract (0, 1, 2), and 4-verdict model.',
    '- [Security & Encrypted Cache](guides/security.md): Split CI trust boundary, opt-in XChaCha20-Poly1305 encryption, symlink rejection, and SLSA attestations.',
    '',
    '## Comparisons',
    '',
    'Honest trade-off breakdowns against other PostgreSQL migration linters.',
    '',
    '- [Overview Comparison](compare.md): 300-case benchmark summary and side-by-side matrix of safe-migrate, Squawk, Eugene, pgfence, and MigrationPilot.',
    '- [safe-migrate vs Squawk](vs/squawk.md): Stateless AST linting vs transactional catalog simulation.',
    '- [safe-migrate vs Eugene](vs/eugene.md): Offline cached catalog simulation vs static lint and live pg_locks tracing.',
    '- [safe-migrate vs Atlas](vs/atlas.md): Schema-as-code platform vs zero-Docker offline linter.',
    '- [safe-migrate vs pgfence](vs/pgfence.md): Node/TypeScript auto-fix and live tracing vs static Rust binary.',
    '- [safe-migrate vs MigrationPilot](vs/migrationpilot.md): Embedded PGlite execution and MCP vs encrypted offline catalog cache.',
    '- [Open Detection Benchmarks](benchmarks.md): Reproducible 300-case PostgreSQL 15, 18, and 19 detection benchmark across safe-migrate, Squawk, Eugene, pgfence, and MigrationPilot.',
    '',
    `## Rules Reference (${catalog.counts.total} Primary Rules)`,
    '',
    `Complete catalog of ${catalog.counts.default_enabled} default-on and ${catalog.counts.opt_in} opt-in rules (plus ${catalog.counts.secondary} secondary finding IDs). Each Markdown page includes the unsafe example, safe rewrite, and safe-migrate.toml override.`,
    '',
  ];

  for (const rule of catalog.rules) {
    const status = rule.default_enabled ? rule.default_tier : `opt-in, ${rule.default_tier}`;
    lines.push(`- [${rule.id}](rules/${rule.id}.md): (${status}) ${rule.summary}`);
  }

  lines.push('');

  return new Response(lines.join('\n'), {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
