#!/usr/bin/env node
/**
 * Build-time generator for `site/src/data/hero-workbench.json`.
 * Runs the native `hero_data` binary inside `crates/safe-migrate-wasm` so every
 * Home Hero verdict, finding, and Markdown preview is 100% real safe-migrate output.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteDir, '..');
const manifestPath = path.join(repoRoot, 'crates', 'safe-migrate-wasm', 'Cargo.toml');
const outputPath = path.join(siteDir, 'src', 'data', 'hero-workbench.json');

const stdout = execFileSync(
  'cargo',
  [
    'run',
    '--manifest-path',
    manifestPath,
    '--locked',
    '--quiet',
    '--bin',
    'hero_data',
  ],
  {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  }
);

const parsed = JSON.parse(stdout);
if (!Array.isArray(parsed.scenarios) || parsed.scenarios.length !== 3) {
  throw new Error(`Expected 3 hero scenarios, got ${parsed.scenarios?.length}`);
}

fs.mkdirSync(path.dirname(outputPath), { recursive: true });
fs.writeFileSync(outputPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
console.log(
  `Generated hero-workbench.json (${parsed.scenarios.length} scenarios x ${parsed.stops.length} stops)`
);
