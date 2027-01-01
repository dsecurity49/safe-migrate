import type { APIRoute } from 'astro';
import fs from 'node:fs';
import path from 'node:path';
import { absoluteUrl } from '../lib/paths';

interface RulesCatalog {
  rules: Array<{ id: string }>;
}

const STATIC_PATHS = [
  '/',
  '/playground/',
  '/rules/',
  '/guides/ci-setup/',
  '/guides/local-and-ai-agents/',
  '/guides/frameworks/',
  '/guides/configuration/',
  '/guides/security/',
  '/compare/',
  '/benchmarks/',
  '/vs/squawk/',
  '/vs/eugene/',
  '/vs/atlas/',
  '/vs/pgfence/',
  '/vs/migrationpilot/',
];

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export const GET: APIRoute = () => {
  const catalog = JSON.parse(
    fs.readFileSync(
      path.resolve(process.cwd(), 'src', 'data', 'rules-catalog.json'),
      'utf8'
    )
  ) as RulesCatalog;

  const allPaths = [
    ...STATIC_PATHS,
    ...catalog.rules.map((r) => `/rules/${r.id}/`),
  ];

  const urls = allPaths
    .map((p) => `  <url><loc>${escapeXml(absoluteUrl(p))}</loc></url>`)
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;

  return new Response(xml, {
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
};
