import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { transformSync } from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pathsTs = fs.readFileSync(path.resolve(__dirname, '../src/lib/paths.ts'), 'utf8');
const { code } = transformSync(pathsTs, { loader: 'ts', format: 'esm' });
const { withBase, absoluteUrl } = await import(
  `data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`
);

// Directory routes get trailing slash
assert.equal(withBase('/'), '/safe-migrate/');
assert.equal(withBase('/rules'), '/safe-migrate/rules/');
assert.equal(withBase('/rules/'), '/safe-migrate/rules/');
assert.equal(withBase('/rules/#secondary-findings'), '/safe-migrate/rules/#secondary-findings');
assert.equal(
  withBase('/playground?rule=require-concurrent-index'),
  '/safe-migrate/playground/?rule=require-concurrent-index'
);
assert.equal(withBase('/safe-migrate/guides/ci-setup'), '/safe-migrate/guides/ci-setup/');

// Extensioned static endpoints MUST NOT get trailing slash
assert.equal(withBase('/llms.txt'), '/safe-migrate/llms.txt');
assert.equal(withBase('/sitemap.xml'), '/safe-migrate/sitemap.xml');
assert.equal(
  withBase('/rules/require-concurrent-index.md'),
  '/safe-migrate/rules/require-concurrent-index.md'
);
assert.equal(withBase('/pagefind/pagefind.js'), '/safe-migrate/pagefind/pagefind.js');

// External and hash links pass through untouched
assert.equal(withBase('#workbench'), '#workbench');
assert.equal(
  withBase('https://github.com/dsecurity49/safe-migrate'),
  'https://github.com/dsecurity49/safe-migrate'
);
assert.equal(withBase('//cdn.example.com/app.js'), '//cdn.example.com/app.js');

// absoluteUrl uses SITE_ORIGIN + withBase
assert.equal(absoluteUrl('/rules/table-lock.md'), 'https://dsecurity49.github.io/safe-migrate/rules/table-lock.md');

console.log('withBase path checks passed (14/14)');
