import type { APIRoute, GetStaticPaths } from 'astro';
import fs from 'node:fs';
import path from 'node:path';
import { absoluteUrl } from '../../lib/paths';

interface PrimaryRule {
  id: string;
  title: string;
  summary: string;
  overview: string;
  why_it_breaks: string;
  when_it_fires: string[];
  how_to_fix: string[];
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
    rule.overview,
    '',
    '## Breaks prod (Unsafe SQL)',
    '',
    '```sql',
    rule.unsafe_sql.trim(),
    '```',
    '',
    '## Safe rewrite',
    '',
    '```sql',
    rule.safe_sql.trim(),
    '```',
    '',
    '## What happens in Postgres',
    '',
    rule.why_it_breaks,
    '',
    '## When this rule fires',
    '',
    ...rule.when_it_fires.map((item) => `- ${item}`),
    '',
    '## How to fix it',
    '',
    ...rule.how_to_fix.map((step, i) => `${i + 1}. ${step}`),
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
