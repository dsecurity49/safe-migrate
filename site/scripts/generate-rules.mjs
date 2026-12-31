import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteDir, '..');
const liveTestsDir = path.join(repoRoot, 'live_tests');
const registryPath = path.join(repoRoot, 'src', '_internal', 'rules', 'registry.rs');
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

const CURATED_DOC_EXAMPLES = {
  'irreversible-migration': {
    safeSql: '-- Keep the column during rollout, stop reading/writing it in app code,\n-- then drop it in a separate follow-up migration after verification.\nALTER TABLE orders ALTER COLUMN legacy_code DROP NOT NULL;',
  },
  'table-lock': {
    safeSql: '-- Avoid explicit LOCK TABLE in ACCESS EXCLUSIVE mode; rely on row-level\n-- locks or set a bounded lock_timeout before DDL.\nSET lock_timeout = \'2s\';\nSELECT id FROM test_table WHERE id = 1 FOR UPDATE;',
  },
  'drop-database': {
    safeSql: '-- Drop databases out-of-band during planned decommission, not inside\n-- application schema migrations.\nSELECT current_database();',
  },
  'create-table-as-select': {
    safeSql: 'CREATE TABLE orders_archive (LIKE orders INCLUDING DEFAULTS);\n-- Backfill in bounded primary-key batches outside the DDL transaction:\nINSERT INTO orders_archive SELECT * FROM orders WHERE id > 0 AND id <= 5000;',
  },
  'lock-risk': {
    safeSql: 'SET lock_timeout = \'2s\';\nALTER TABLE parent ADD CONSTRAINT chk_positive CHECK (id > 0) NOT VALID;\nALTER TABLE parent VALIDATE CONSTRAINT chk_positive;',
  },
  'restrictive-policy': {
    safeSql: '-- Ensure at least one intentional permissive policy grants baseline access\n-- before layering a narrower RESTRICTIVE policy for the target role.\nCREATE POLICY p_tenant_allow ON test_table AS PERMISSIVE FOR SELECT TO app_user USING (tenant_id = current_setting(\'app.tenant_id\')::int);\nCREATE POLICY p_active_only ON test_table AS RESTRICTIVE FOR SELECT TO app_user USING (deleted_at IS NULL);',
  },
  'disable-trigger': {
    safeSql: '-- Keep triggers enabled during migrations; scope bulk backfills with a\n-- guarded condition inside the trigger instead of DISABLE TRIGGER ALL.\nALTER TABLE test_table ENABLE TRIGGER USER;',
  },
  'broken-compute': {
    safeSql: '-- Update dependent triggers, views, or generated columns before changing\n-- or dropping a referenced function signature.\nCREATE OR REPLACE FUNCTION calc_total(a integer, b integer) RETURNS integer\nLANGUAGE sql IMMUTABLE AS $$ SELECT a + b $$;',
  },
  'function-volatility-change': {
    safeSql: '-- Keep IMMUTABLE functions stable for existing expression indexes;\n-- introduce a new versioned function if volatility must change.\nCREATE OR REPLACE FUNCTION normalize_code_v2(v text) RETURNS text\nLANGUAGE sql STABLE AS $$ SELECT lower(v) $$;',
  },
  'alter-type-add-value-txn': {
    unsafeSql: 'BEGIN;\nALTER TYPE my_enum ADD VALUE \'d\';\nINSERT INTO test_table (status) VALUES (\'d\'); -- SQLSTATE 55P04 on PG 12-19\nCOMMIT;',
    safeSql: '-- Commit ADD VALUE before referencing the new enum label in DML/defaults:\nALTER TYPE my_enum ADD VALUE IF NOT EXISTS \'d\';',
  },
  'unindexed-fk-cascade-scan': {
    safeSql: 'CREATE INDEX CONCURRENTLY idx_cascade_child_parent_id ON cascade_child (parent_id);\nDELETE FROM test_table WHERE id = 1;',
  },
  'dml-after-access-exclusive-lock': {
    safeSql: '-- Split DDL and data backfill into separate transactions so locks are not held across DML:\nSET lock_timeout = \'2s\';\nALTER TABLE test_table ADD COLUMN note text;',
  },
  'subscription-uncoordinated-teardown': {
    safeSql: '-- On the subscriber cluster first, drop or alter the subscription:\n-- DROP SUBSCRIPTION sub_app;\n-- Then drop the upstream publication on the publisher:\nDROP PUBLICATION pub_app;',
  },
  'missing-fk-index': {
    safeSql: 'CREATE TABLE child_orders (\n  id integer PRIMARY KEY,\n  parent_id integer NOT NULL REFERENCES parent_accounts(id)\n);\nCREATE INDEX idx_child_orders_parent_id ON child_orders (parent_id);',
  },
  'drop-generated-expression': {
    safeSql: '-- On PG 18+, DROP EXPRESSION only applies to STORED generated columns and takes ACCESS EXCLUSIVE.\nSET lock_timeout = \'2s\';\nALTER TABLE test_table ADD COLUMN notes_manual text;',
  },
  'nulls-not-distinct-nullable': {
    safeSql: '-- PostgreSQL 15+ NULLS NOT DISTINCT treats multiple NULLs as duplicates;\n-- pair it with NOT NULL or verify existing rows contain at most one NULL.\nCREATE TABLE emails (id integer PRIMARY KEY, email text NOT NULL UNIQUE);',
  },
  'fk-restrict-sqlstate-change': {
    safeSql: '-- On PostgreSQL 18+, ON DELETE RESTRICT raises SQLSTATE 23001 instead of 23503.\n-- Use ON DELETE NO ACTION if callers match 23503, or handle both SQLSTATEs.\nALTER TABLE child_orders ADD CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES parent_accounts(id) ON DELETE NO ACTION NOT VALID;',
  },
  'btree-index-row-size': {
    safeSql: '-- Index a bounded prefix/hash expression or use GIN tsvector instead of indexing unbounded text in B-tree:\nCREATE INDEX CONCURRENTLY idx_articles_body_fts ON articles USING gin (to_tsvector(\'english\', body));',
  },
  'require-explicit-fk-on-delete': {
    safeSql: 'ALTER TABLE child_orders\n  ADD CONSTRAINT fk_child_parent\n  FOREIGN KEY (parent_id) REFERENCES parent_accounts(id)\n  ON DELETE RESTRICT NOT VALID;',
  },
  'rls-default-deny': {
    safeSql: 'ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;\nCREATE POLICY accounts_all_tenant ON accounts FOR ALL TO app_user\n  USING (tenant_id = current_setting(\'app.tenant_id\')::int)\n  WITH CHECK (tenant_id = current_setting(\'app.tenant_id\')::int);',
  },
  'quadratic-offset-backfill': {
    safeSql: '-- Use keyset pagination instead of OFFSET for O(N) backfills:\nUPDATE orders SET status = \'migrated\'\nWHERE id IN (SELECT id FROM orders WHERE id > $last_id ORDER BY id LIMIT 1000);',
  },
  'blocking-mat-view-refresh': {
    unsafeSql: 'REFRESH MATERIALIZED VIEW daily_sales_summary;',
    safeSql: 'CREATE UNIQUE INDEX CONCURRENTLY idx_daily_sales_summary_id ON daily_sales_summary (id);\nREFRESH MATERIALIZED VIEW CONCURRENTLY daily_sales_summary;',
  },
  'pgvector-hnsw-params': {
    unsafeSql: 'CREATE TABLE public.embeddings (id integer PRIMARY KEY, vec vector(1536));\nCREATE INDEX idx_embeddings_vec ON public.embeddings USING hnsw (vec vector_l2_ops);',
    safeSql: 'CREATE TABLE public.embeddings (id integer PRIMARY KEY, vec vector(1536));\nCREATE INDEX CONCURRENTLY idx_embeddings_vec ON public.embeddings USING hnsw (vec vector_l2_ops) WITH (m = 16, ef_construction = 64);',
  },
  'create-trigger-on-hot-table': {
    safeSql: 'SET lock_timeout = \'2s\';\nCREATE TRIGGER audit_orders AFTER INSERT ON orders\n  FOR EACH ROW EXECUTE FUNCTION log_order_change();',
  },
};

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
    const docOverride = CURATED_DOC_EXAMPLES[ruleId] ?? {};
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
      unsafeSql: docOverride.unsafeSql ?? rawUnsafe,
      safeSql: docOverride.safeSql ?? rawSafe,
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

  const fixtureMap = indexLiveTestDirs();
  const missingFixtures = [];

  const rules = payload.rules.map((rule) => {
    const category = IMPACT_TO_CATEGORY[rule.impact];
    if (!category) {
      throw new Error(`Unmapped impact "${rule.impact}" on rule "${rule.id}"`);
    }
    const fixture = fixtureMap.get(rule.id);
    if (!fixture || !fixture.unsafeSql || !fixture.safeSql) {
      missingFixtures.push(rule.id);
    }
    return {
      id: rule.id,
      title: rule.title,
      summary: rule.summary,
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
      unsafe_sql: fixture?.unsafeSql ?? '',
      safe_sql: fixture?.safeSql ?? '',
    };
  });

  if (missingFixtures.length > 0) {
    throw new Error(
      `Missing paired unsafe/safe live_tests fixtures for rules: ${missingFixtures.join(', ')}`,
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
