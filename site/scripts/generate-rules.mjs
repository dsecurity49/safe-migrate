import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteDir, '..');
const liveTestsDir = path.join(repoRoot, 'live_tests');
const registryPath = path.join(repoRoot, 'src', '_internal', 'rules', 'registry.rs');
const ruleDocsPath = path.join(siteDir, 'src', 'data', 'rule-docs.json');
const outPath = path.join(siteDir, 'src', 'data', 'rules-catalog.json');

const LEGACY_SKIP_DIRS = new Set([
  'rule_30_partition_bounds',
  'rule_32_alter-index',
  'rule_33_set-storage-lock',
]);

const IMPACT_TO_CATEGORY = {
  locking: { slug: 'locks-and-rewrites', label: 'Locks & Rewrites' },
  rewrite: { slug: 'locks-and-rewrites', label: 'Locks & Rewrites' },
  'data loss': { slug: 'data-loss', label: 'Data Loss & Destructive' },
  availability: { slug: 'availability-and-performance', label: 'Availability & Performance' },
  performance: { slug: 'availability-and-performance', label: 'Availability & Performance' },
  'query planning': { slug: 'availability-and-performance', label: 'Availability & Performance' },
  security: { slug: 'security-and-access', label: 'Security & Access Control' },
  'access control': { slug: 'security-and-access', label: 'Security & Access Control' },
  correctness: { slug: 'correctness-and-schema', label: 'Correctness & Schema Design' },
  'schema design': { slug: 'correctness-and-schema', label: 'Correctness & Schema Design' },
  replication: { slug: 'replication-and-compatibility', label: 'Replication & Compatibility' },
  compatibility: { slug: 'replication-and-compatibility', label: 'Replication & Compatibility' },
  operability: { slug: 'operability-and-confidence', label: 'Operability & Confidence' },
  confidence: { slug: 'operability-and-confidence', label: 'Operability & Confidence' },
};

const SECONDARY_META = {
  'blocking-index-constraint': {
    parent_rule: 'blocking-constraint',
    description:
      'Emitted when adding a UNIQUE or PRIMARY KEY constraint builds a new backing index inline under ACCESS EXCLUSIVE instead of USING INDEX.',
  },
  'set-storage-lock': {
    parent_rule: 'lock-risk',
    description:
      'Emitted when ALTER TABLE ... SET STORAGE / SET COMPRESSION acquires an unexpected lock on an existing large table.',
  },
  'table-rewrite-access-method': {
    parent_rule: 'type-change-rewrite',
    description:
      'Emitted when ALTER TABLE ... SET ACCESS METHOD rewrites the entire table heap under ACCESS EXCLUSIVE.',
  },
  'require-concurrent-drop-index': {
    parent_rule: 'require-concurrent-index',
    description:
      'Emitted when DROP INDEX runs without CONCURRENTLY on a large table, blocking reads and writes.',
  },
  'inline-suppression-disabled': {
    parent_rule: null,
    description:
      'Emitted as a Tier 1 HALT when a migration contains an inline suppression comment while allow_inline_suppressions = false (the default).',
  },
  'backwards-incompatible-rename': {
    parent_rule: 'irreversible-migration',
    description:
      'Emitted when renaming a table, column, or object breaks live application queries expecting the previous identifier.',
  },
  'destructive-object-drop': {
    parent_rule: 'irreversible-migration',
    description:
      'Emitted when dropping a constraint, index, view, routine, or other catalog object removes live schema dependencies.',
  },
  'indexed-collation-rebuild': {
    parent_rule: 'type-change-rewrite',
    description:
      'Emitted when refreshing or altering a collation requires rebuilding dependent text/citext indexes to prevent corruption.',
  },
};

function runRulesJson() {
  if (process.env.SAFE_MIGRATE_BIN) {
    const stdout = execFileSync(process.env.SAFE_MIGRATE_BIN, ['rules', '--json'], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    });
    return JSON.parse(stdout);
  }

  const stdout = execFileSync(
    'cargo',
    ['run', '--locked', '--quiet', '--', 'rules', '--json'],
    {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    },
  );
  return JSON.parse(stdout);
}

const CURATED_FIXTURE_FILES = {
  'blocking-partition-mutation': { safeFile: 'safe_012_detach_concurrently.sql' },
  'concurrent-in-transaction': { safeFile: 'safe_003_create_concurrently.sql' },
};

function loadRuleDocs() {
  if (!fs.existsSync(ruleDocsPath)) {
    throw new Error(`Missing rule documentation file: ${ruleDocsPath}`);
  }
  return JSON.parse(fs.readFileSync(ruleDocsPath, 'utf8'));
}

function cleanFixtureSql(raw) {
  const directiveRe =
    /^--\s*(expect|forbid|require-pg|skip-pg|pg-version|pg-min|config|framework|assume-in-transaction|strict-lock-timeout|opt-in rule|safe)\s*:/i;
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const filtered = lines.filter((line) => !directiveRe.test(line.trim()));
  return filtered.join('\n').trim();
}

function indexLiveTestDirs() {
  const map = new Map();
  for (const entry of fs.readdirSync(liveTestsDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || !entry.name.startsWith('rule_')) continue;
    if (LEGACY_SKIP_DIRS.has(entry.name)) continue;
    const match = /^rule_(\d+)_(.+)$/.exec(entry.name);
    if (!match) continue;
    const ruleId = match[2];
    const dirPath = path.join(liveTestsDir, entry.name);
    const files = fs
      .readdirSync(dirPath)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const fileOverride = CURATED_FIXTURE_FILES[ruleId] ?? {};
    const unsafeFile = fileOverride.unsafeFile ?? files.find((f) => !f.startsWith('safe_')) ?? null;
    const safeFile = fileOverride.safeFile ?? files.find((f) => f.startsWith('safe_')) ?? null;

    const rawUnsafe = unsafeFile
      ? cleanFixtureSql(fs.readFileSync(path.join(dirPath, unsafeFile), 'utf8'))
      : null;
    const rawSafe = safeFile
      ? cleanFixtureSql(fs.readFileSync(path.join(dirPath, safeFile), 'utf8'))
      : null;

    map.set(ruleId, {
      dir: entry.name,
      unsafeFile,
      safeFile,
      playgroundSql: rawUnsafe,
      rawSafeSql: rawSafe,
    });
  }
  return map;
}

function parseSecondaryRules() {
  const src = fs.readFileSync(registryPath, 'utf8');
  const blockMatch = /const SECONDARY_RULES:\s*&\[SecondaryRule\]\s*=\s*&\[([\s\S]*?)\];/.exec(src);
  if (!blockMatch) {
    throw new Error('Could not locate SECONDARY_RULES in src/_internal/rules/registry.rs');
  }
  const entryRe = /SecondaryRule\s*\{\s*id:\s*"([^"]+)",\s*title:\s*"([^"]+)",\s*\}/g;
  const results = [];
  let m;
  while ((m = entryRe.exec(blockMatch[1])) !== null) {
    const id = m[1];
    const title = m[2];
    const meta = SECONDARY_META[id] ?? {
      parent_rule: null,
      description: 'Auxiliary finding ID emitted by safe-migrate analysis.',
    };
    results.push({
      id,
      title,
      parent_rule: meta.parent_rule,
      description: meta.description,
    });
  }
  return results;
}

function buildTomlSnippet(rule) {
  const lines = [`[rules.${rule.id}]`];
  if (rule.default_enabled) {
    lines.push('disabled = false  # set to true to disable this rule');
  } else {
    lines.push('disabled = false  # opt-in rule; include this block to enable');
  }
  if (rule.supported_configuration_fields.includes('tier1_threshold_rows')) {
    const t1 = rule.effective?.tier1_threshold_rows ?? 100000;
    lines.push(`tier1_threshold_rows = ${t1}`);
  }
  if (rule.supported_configuration_fields.includes('tier2_threshold_rows')) {
    const t2 = rule.effective?.tier2_threshold_rows ?? 10000;
    lines.push(`tier2_threshold_rows = ${t2}`);
  }
  return lines.join('\n');
}

function main() {
  const payload = runRulesJson();
  if (payload.schema_version !== 3) {
    throw new Error(`Expected rules --json schema_version 3, got ${payload.schema_version}`);
  }

  const ruleDocs = loadRuleDocs();
  const fixtureMap = indexLiveTestDirs();
  const missingFixtures = [];
  const missingDocs = [];

  const rules = payload.rules.map((rule) => {
    const category = IMPACT_TO_CATEGORY[rule.impact];
    if (!category) {
      throw new Error(`Unmapped impact "${rule.impact}" on rule "${rule.id}"`);
    }
    const fixture = fixtureMap.get(rule.id);
    if (!fixture || !fixture.playgroundSql || !fixture.rawSafeSql) {
      missingFixtures.push(rule.id);
    }
    const doc = ruleDocs[rule.id];
    const hasCompleteDoc =
      doc &&
      typeof doc.overview === 'string' &&
      doc.overview.trim().length > 0 &&
      typeof doc.why_it_breaks === 'string' &&
      doc.why_it_breaks.trim().length > 0 &&
      Array.isArray(doc.when_it_fires) &&
      doc.when_it_fires.length > 0 &&
      Array.isArray(doc.how_to_fix) &&
      doc.how_to_fix.length > 0 &&
      typeof doc.unsafe_sql === 'string' &&
      doc.unsafe_sql.trim().length > 0 &&
      typeof doc.safe_sql === 'string' &&
      doc.safe_sql.trim().length > 0;

    if (!hasCompleteDoc) {
      missingDocs.push(rule.id);
    }

    return {
      id: rule.id,
      title: rule.title,
      summary: rule.summary,
      overview: doc?.overview?.trim() ?? rule.summary,
      why_it_breaks: doc?.why_it_breaks?.trim() ?? '',
      when_it_fires: doc?.when_it_fires ?? [],
      how_to_fix: doc?.how_to_fix ?? [],
      impact: rule.impact,
      category_slug: category.slug,
      category_label: category.label,
      default_tier: rule.default_tier,
      default_enabled: rule.default_enabled,
      recipe: rule.recipe,
      supported_configuration_fields: rule.supported_configuration_fields,
      effective: rule.effective,
      toml_snippet: buildTomlSnippet(rule),
      fixture_dir: fixture?.dir ?? null,
      unsafe_file: fixture?.unsafeFile ?? null,
      safe_file: fixture?.safeFile ?? null,
      unsafe_sql: doc?.unsafe_sql?.trim() ?? fixture?.playgroundSql ?? '',
      safe_sql: doc?.safe_sql?.trim() ?? fixture?.rawSafeSql ?? '',
      playground_sql: fixture?.playgroundSql ?? doc?.unsafe_sql?.trim() ?? '',
    };
  });

  if (missingFixtures.length > 0) {
    throw new Error(
      `Missing paired unsafe/safe live_tests fixtures for rules: ${missingFixtures.join(', ')}`,
    );
  }
  if (missingDocs.length > 0) {
    throw new Error(
      `Missing or incomplete rule-docs.json entries for rules: ${missingDocs.join(', ')}`,
    );
  }

  const secondaryRules = parseSecondaryRules();
  if (secondaryRules.length !== 8) {
    throw new Error(`Expected 8 secondary finding IDs, found ${secondaryRules.length}`);
  }
  const primaryIds = new Set(rules.map((r) => r.id));
  for (const sec of secondaryRules) {
    if (sec.parent_rule && !primaryIds.has(sec.parent_rule)) {
      throw new Error(`Secondary rule "${sec.id}" references unknown parent_rule "${sec.parent_rule}"`);
    }
  }

  const categoriesMap = new Map();
  for (const r of rules) {
    if (!categoriesMap.has(r.category_slug)) {
      categoriesMap.set(r.category_slug, {
        slug: r.category_slug,
        label: r.category_label,
        count: 0,
      });
    }
    categoriesMap.get(r.category_slug).count += 1;
  }

  const catalog = {
    schema_version: payload.schema_version,
    counts: {
      total: rules.length,
      default_enabled: rules.filter((r) => r.default_enabled).length,
      opt_in: rules.filter((r) => !r.default_enabled).length,
      secondary: secondaryRules.length,
    },
    categories: Array.from(categoriesMap.values()),
    rules,
    secondary_rules: secondaryRules,
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(catalog, null, 2)}\n`);
  console.log(
    `Generated rules catalog: ${catalog.counts.total} primary (${catalog.counts.default_enabled} default-on, ${catalog.counts.opt_in} opt-in) + ${catalog.counts.secondary} secondary IDs`,
  );
}

main();
