import type { APIRoute, GetStaticPaths } from 'astro';
import fs from 'node:fs';
import path from 'node:path';
import { absoluteUrl } from '../../lib/paths';

interface PrimaryRule {
  id: string;
  title: string;
  summary: string;
  impact: string;
  category_label: string;
  default_tier: string;
  default_enabled: boolean;
  recipe: string;
  toml_snippet: string;
  unsafe_sql: string;
  safe_sql: string;
}

interface RulesCatalog {
  rules: PrimaryRule[];
}

export const getStaticPaths: GetStaticPaths = () => {
  const catalog = JSON.parse(
    fs.readFileSync(
      path.resolve(process.cwd(), 'src', 'data', 'rules-catalog.json'),
      'utf8'
    )
  ) as RulesCatalog;

  return catalog.rules.map((rule) => ({
    params: { id: rule.id },
    props: { rule },
  }));
};

export const GET: APIRoute = ({ props }) => {
  const { rule } = props as { rule: PrimaryRule };
  const htmlUrl = absoluteUrl(`/rules/${rule.id}/`);
  const status = rule.default_enabled ? 'Default-on' : 'Opt-in';

  const md = [
    `# ${rule.id}: ${rule.title}`,
    '',
    `- URL: ${htmlUrl}`,
    `- Category: ${rule.category_label} (${rule.impact})`,
    `- Default tier: ${rule.default_tier} (${status})`,
    '',
    rule.summary,
    '',
    '## Remediation',
    '',
    rule.recipe,
    '',
    '## Unsafe SQL',
    '',
    '```sql',
    rule.unsafe_sql.trim(),
    '```',
    '',
    '## Safe Rewrite',
    '',
    '```sql',
    rule.safe_sql.trim(),
    '```',
    '',
    '## Configuration (`safe-migrate.toml`)',
    '',
    '```toml',
    rule.toml_snippet.trim(),
    '```',
    '',
  ].join('\n');

  return new Response(md, {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
