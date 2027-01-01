import catalogData from '../data/rules-catalog.json';

export interface PrimaryRule {
  id: string;
  title: string;
  summary: string;
  overview: string;
  why_it_breaks: string;
  when_it_fires: string[];
  how_to_fix: string[];
  impact: string;
  category_slug: string;
  category_label: string;
  default_tier: 'Tier1' | 'Tier2' | 'Tier3';
  default_enabled: boolean;
  recipe: string;
  supported_configuration_fields: string[];
  effective: {
    enabled: boolean;
    tier1_threshold_rows?: number;
    tier2_threshold_rows?: number;
  };
  toml_snippet: string;
  fixture_dir: string | null;
  unsafe_file: string | null;
  safe_file: string | null;
  unsafe_sql: string;
  safe_sql: string;
  playground_sql: string;
}

export interface SecondaryRule {
  id: string;
  title: string;
  parent_rule: string | null;
  description: string;
}

export interface RuleCategory {
  slug: string;
  label: string;
  count: number;
}

export interface RulesCatalog {
  schema_version: number;
  counts: {
    total: number;
    default_enabled: number;
    opt_in: number;
    secondary: number;
  };
  categories: RuleCategory[];
  rules: PrimaryRule[];
  secondary_rules: SecondaryRule[];
}

export const rulesCatalog = catalogData as RulesCatalog;

export function tierMeta(tier: PrimaryRule['default_tier']): {
  label: 'HALT' | 'WARN' | 'SAFE';
  tierLabel: string;
  badgeClass: string;
} {
  switch (tier) {
    case 'Tier1':
      return { label: 'HALT', tierLabel: 'Tier 1', badgeClass: 'badge-halt' };
    case 'Tier2':
      return { label: 'WARN', tierLabel: 'Tier 2', badgeClass: 'badge-warn' };
    case 'Tier3':
      return { label: 'SAFE', tierLabel: 'Tier 3', badgeClass: 'badge-safe' };
  }
}

export function buildPrComment(rule: PrimaryRule): string {
  const tier = tierMeta(rule.default_tier);
  const fixSteps = rule.how_to_fix.map((step, i) => `${i + 1}. ${step}`).join('\n');
  return [
    `### ${tier.label}: ${rule.title} (\`${rule.id}\`)`,
    '',
    `**Impact:** ${rule.impact}  `,
    `**What happens in Postgres:** ${rule.why_it_breaks}`,
    '',
    '**How to fix it:**',
    fixSteps,
    '',
    '```sql',
    rule.safe_sql,
    '```',
  ].join('\n');
}
