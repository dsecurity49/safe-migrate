import type { APIRoute, GetStaticPaths } from 'astro';
import { loadActionMeta } from '../../lib/action-meta';
import { absoluteUrl } from '../../lib/paths';

interface GuideDoc {
  slug: string;
  body: string;
}

function buildGuides(): GuideDoc[] {
  const { inputs, outputs } = loadActionMeta();

  const inputsTable = [
    '| Input | Default | Description |',
    '| :--- | :--- | :--- |',
    ...inputs.map(
      (i) => `| \`${i.name}\` | \`${i.defaultValue === '' ? '""' : i.defaultValue}\` | ${i.description.replace(/\|/g, '\\|')} |`
    ),
  ].join('\n');

  const outputsTable = [
    '| Output | Description |',
    '| :--- | :--- |',
    ...outputs.map(
      (o) => `| \`${o.name}\` | ${o.description.replace(/\|/g, '\\|')} |`
    ),
  ].join('\n');

  return [
    {
      slug: 'ci-setup',
      body: `# GitHub Actions & CI Setup

URL: ${absoluteUrl('/guides/ci-setup/')}

## Rollout Tiers

1. **15-Second Preview (no DB):** \`no-cache: 'true'\`, \`changed-only: 'true'\`, \`advisory: 'true'\` with \`pull_request\` and \`merge_group\` triggers.
2. **Simple Private Repo:** commit refreshed plaintext \`.safe-migrate.cache\` and set \`encrypted-cache: 'false'\`.
3. **Production Zero-Trust:** run \`safe-migrate init github-actions --path migrations --configure-secrets\`. The scheduled \`safe-migrate-baseline\` sync job holds \`SAFE_MIGRATE_DATABASE_URL\` + \`SAFE_MIGRATE_CACHE_KEY\`, while PR jobs only receive \`SAFE_MIGRATE_CACHE_KEY\`. The generated PR job uses built-in defaults; add \`config: safe-migrate.toml\` and \`config-ref: origin/main\` explicitly to apply repository config from your trusted base branch.

## Least-Privilege PostgreSQL Grants

Catalog-only role (no SELECT on user tables):

\`\`\`sql
CREATE ROLE safe_migrate_ro LOGIN PASSWORD 'replace-with-strong-password';
GRANT CONNECT ON DATABASE app TO safe_migrate_ro;
GRANT USAGE ON SCHEMA public TO safe_migrate_ro;
\`\`\`

Optional full column statistics (PG 14+):

\`\`\`sql
GRANT pg_read_all_data TO safe_migrate_ro;
-- ALTER ROLE safe_migrate_ro BYPASSRLS;
\`\`\`

## Fork PRs & Runners

Fork PRs never receive \`SAFE_MIGRATE_CACHE_KEY\` or \`SAFE_MIGRATE_DATABASE_URL\`; never use \`pull_request_target\` to expose secrets. Runners must be \`>= 2.327.1\` (Node 24). After upgrading across cache format versions, re-run \`safe-migrate sync\`.

## Action Inputs (${inputs.length})

${inputsTable}

## Action Outputs (${outputs.length})

${outputsTable}
`,
    },
    {
      slug: 'local-and-ai-agents',
      body: `# Local Workflow & AI Agents

URL: ${absoluteUrl('/guides/local-and-ai-agents/')}

## Local CLI

\`\`\`bash
safe-migrate sync --out .safe-migrate.cache
safe-migrate cache inspect --cache .safe-migrate.cache --json
safe-migrate lint-chain -d migrations --cache .safe-migrate.cache
safe-migrate lint -f migrations/0042_add_idx.sql -i
\`\`\`

Set \`auto_sync = true\` in \`safe-migrate.toml\` to refresh stale local caches automatically.

## Coding Agent Hooks

- **Claude Code:** \`PostToolUse\` uses stderr + exit \`2\`; \`PreToolUse\` uses stdout JSON \`hookSpecificOutput.permissionDecision: "deny"\` + exit \`0\`. Both check \`$rc -eq 2\` and fail open (\`exit 0\`) on exit \`1\` operational errors.
- **Cursor:** place rules in top-level \`.cursor/rules/safe-migrate.mdc\` with \`globs:\` frontmatter (avoid plain \`.md\` or nested subfolders).
- **GitHub Copilot:** \`.github/instructions/migrations.instructions.md\` with \`applyTo: "**/migrations/**/*.sql"\`.
- **AGENTS.md:** instruct agents to run \`safe-migrate lint -f <file>\`, fix exit \`2\` HALTs, report exit \`1\` operational errors, and never add inline ignore comments.
`,
    },
    {
      slug: 'frameworks',
      body: `# Frameworks & Migration Layouts

URL: ${absoluteUrl('/guides/frameworks/')}

Set \`framework = "<preset>"\` in \`safe-migrate.toml\` so implicit transaction wrapping is modeled accurately.

Supported presets (11): \`prisma\`, \`drizzle\`, \`flyway\`, \`liquibase\`, \`diesel\`, \`sqlx\`, \`goose\`, \`alembic\`, \`rails\`, \`supabase\`, \`golang-migrate\`.

\`safe-migrate lint-chain -d <dir>\` auto-detects 7 directory layouts (flat SQL, Prisma \`<dir>/migration.sql\`, Diesel \`<dir>/up.sql\`, Drizzle, Supabase, Flyway \`V<ver>__*.sql\`, and golang-migrate \`.up.sql\`). Diesel (\`down.sql\`), golang-migrate (\`*.down.sql\`), and Flyway (\`U*__*.sql\`) exclude rollback files automatically; flat SQL directories include all top-level \`.sql\` files.
`,
    },
    {
      slug: 'configuration',
      body: `# Configuration & Exit Codes

URL: ${absoluteUrl('/guides/configuration/')}

Key \`safe-migrate.toml\` settings:
- \`tier1_threshold_rows = 100000\`
- \`tier2_threshold_rows = 10000\`
- \`stale_stats_days = 7\`
- \`cache_encryption = false\` (enable for \`XChaCha20-Poly1305\` via \`SAFE_MIGRATE_CACHE_KEY\`)
- \`allow_inline_suppressions = false\` (inline ignores fail closed with \`inline-suppression-disabled\`)
- \`assume_pg_version\` (PG 14-19 server version number when no cache is present)
- \`[rules.<id>]\` per-rule enable/disable and threshold overrides

Exit codes:
- \`0\`: SAFE, CAUTIOUS, or SAFE WITH RISK (no blocking Tier 1 findings, or advisory mode)
- \`1\`: operational error (invalid config, unreadable/corrupt cache, missing/malformed decryption key when \`cache_encryption = true\`, or unreadable SQL; when encryption is disabled or a valid \`SAFE_MIGRATE_CACHE_KEY\` is set, a missing cache file falls back to no-cache analysis with reduced confidence)
- \`2\`: HALT (one or more blocking Tier 1 findings)
`,
    },
    {
      slug: 'security',
      body: `# Security & Encrypted Cache

URL: ${absoluteUrl('/guides/security/')}

- **Split CI trust boundary:** A scheduled sync job in a protected environment holds \`SAFE_MIGRATE_DATABASE_URL\` and encrypts the schema cache snapshot with 256-bit \`XChaCha20-Poly1305\` (\`SAFE_MIGRATE_CACHE_KEY\`; opt-in locally, on by default in the split CI workflow). Pull request jobs only receive \`SAFE_MIGRATE_CACHE_KEY\`; set \`config: safe-migrate.toml\` and \`config-ref: origin/main\` in the PR workflow to load repository config from your trusted base branch.
- **Zero SQL execution:** Analysis is 100% static AST + transactional catalog simulation; untrusted PR SQL is never executed.
- **Local hardening:** symlink rejection via \`O_NOFOLLOW\` on Unix and \`symlink_metadata\` checks, \`allow_inline_suppressions = false\` by default, SHA-256 release checksums, and SLSA build provenance attestations.
`,
    },
  ];
}

export const getStaticPaths: GetStaticPaths = () => {
  return buildGuides().map((guide) => ({
    params: { slug: guide.slug },
    props: { body: guide.body },
  }));
};

export const GET: APIRoute = ({ props }) => {
  const { body } = props as { body: string };
  return new Response(body, {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
