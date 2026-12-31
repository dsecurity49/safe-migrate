import assert from 'node:assert/strict';

// Pure JS mirror check for site/src/lib/paths.ts rules
const BASE_PATH = '/safe-migrate';
const EXTENSION_RE = /\/[^/?#]+\.[a-z0-9]{1,8}$/i;

function withBase(input, base = BASE_PATH) {
  if (
    !input ||
    input.startsWith('#') ||
    input.startsWith('http://') ||
    input.startsWith('https://') ||
    input.startsWith('mailto:')
  ) {
    return input;
  }
  const normalizedBase = base.endsWith('/') ? base.slice(0, -1) : base;
  const hashIdx = input.indexOf('#');
  const hash = hashIdx >= 0 ? input.slice(hashIdx) : '';
  const withoutHash = hashIdx >= 0 ? input.slice(0, hashIdx) : input;
  const queryIdx = withoutHash.indexOf('?');
  const query = queryIdx >= 0 ? withoutHash.slice(queryIdx) : '';
  let pathname = queryIdx >= 0 ? withoutHash.slice(0, queryIdx) : withoutHash;
  if (!pathname.startsWith('/')) pathname = `/${pathname}`;
  if (normalizedBase && (pathname === normalizedBase || pathname.startsWith(`${normalizedBase}/`))) {
    pathname = pathname.slice(normalizedBase.length) || '/';
  }
  const hasExtension = EXTENSION_RE.test(pathname);
  if (!hasExtension && !pathname.endsWith('/')) pathname = `${pathname}/`;
  return `${normalizedBase}${pathname}${query}${hash}`;
}

// Directory routes get trailing slash
assert.equal(withBase('/'), '/safe-migrate/');
assert.equal(withBase('/rules'), '/safe-migrate/rules/');
assert.equal(withBase('/rules/'), '/safe-migrate/rules/');
assert.equal(withBase('/rules/#secondary-findings'), '/safe-migrate/rules/#secondary-findings');
assert.equal(withBase('/playground?rule=require-concurrent-index'), '/safe-migrate/playground/?rule=require-concurrent-index');
assert.equal(withBase('/safe-migrate/guides/ci-setup'), '/safe-migrate/guides/ci-setup/');

// Extensioned static endpoints MUST NOT get trailing slash
assert.equal(withBase('/llms.txt'), '/safe-migrate/llms.txt');
assert.equal(withBase('/sitemap.xml'), '/safe-migrate/sitemap.xml');
assert.equal(withBase('/rules/require-concurrent-index.md'), '/safe-migrate/rules/require-concurrent-index.md');
assert.equal(withBase('/pagefind/pagefind.js'), '/safe-migrate/pagefind/pagefind.js');

// External and hash links pass through untouched
assert.equal(withBase('#workbench'), '#workbench');
assert.equal(withBase('https://github.com/dsecurity49/safe-migrate'), 'https://github.com/dsecurity49/safe-migrate');

console.log('withBase path checks passed (12/12)');
