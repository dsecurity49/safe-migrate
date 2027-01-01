export const SITE_ORIGIN = 'https://dsecurity49.github.io';
export const BASE_PATH = '/safe-migrate';
export const REPO_URL = 'https://github.com/dsecurity49/safe-migrate';

const EXTENSION_RE = /\/[^/?#]+\.[a-z0-9]{1,8}$/i;

/**
 * Prefix an internal site route with `/safe-migrate` while preserving:
 * - external URLs (`http://`, `https://`, `mailto:`) and hash-only links (`#...`)
 * - extensioned static endpoints (`.md`, `.txt`, `.xml`, `.json`, `.wasm`, etc.)
 *   WITHOUT appending a trailing slash (required so GitHub Pages serves them cleanly)
 * - directory routes WITH a trailing slash (`trailingSlash: 'always'`).
 */
export function withBase(input: string, base: string = BASE_PATH): string {
  if (
    !input ||
    input.startsWith('#') ||
    input.startsWith('http://') ||
    input.startsWith('https://') ||
    input.startsWith('//') ||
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

  if (!pathname.startsWith('/')) {
    pathname = `/${pathname}`;
  }

  // Strip duplicate base prefix if caller already included it.
  if (
    normalizedBase &&
    (pathname === normalizedBase || pathname.startsWith(`${normalizedBase}/`))
  ) {
    pathname = pathname.slice(normalizedBase.length) || '/';
  }

  const hasExtension = EXTENSION_RE.test(pathname);
  if (!hasExtension && !pathname.endsWith('/')) {
    pathname = `${pathname}/`;
  }

  return `${normalizedBase}${pathname}${query}${hash}`;
}

export function absoluteUrl(input: string): string {
  const rel = withBase(input);
  if (rel.startsWith('http://') || rel.startsWith('https://')) {
    return rel;
  }
  return `${SITE_ORIGIN}${rel}`;
}
