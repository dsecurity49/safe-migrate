import type { APIRoute } from 'astro';
import { loadBenchmarkResults } from '../lib/action-meta';
import { REPO_URL, absoluteUrl } from '../lib/paths';

export const GET: APIRoute = () => {
  const results = loadBenchmarkResults();
  const lines: string[] = [
    '# Open Migration Safety Benchmark',
    '',
    `URL: ${absoluteUrl('/benchmarks/')}`,
    `Corpus: ${REPO_URL}/tree/main/site/benchmarks`,
    '',
  ];

  if (!results) {
    lines.push(
      'The open 250-500 scenario detection corpus is scaffolded under `site/benchmarks/` (`seed/`, `cases/`, `scripts/`) and will populate automatically once `site/benchmarks/results.json` is committed.'
    );
  } else {
    lines.push(
      `Generated at: ${results.generated_at} (${results.total_cases} SQL scenarios across 3 guarantee classes: Static no-DB, Schema-cached static, Live execution).`,
      '',
      '| Tool | Class | Version | True Positives | False Positives |',
      '| :--- | :--- | :--- | ---: | ---: |',
      ...results.tools.map(
        (t) => `| ${t.name} | ${t.class} | ${t.version} | ${t.tp} | ${t.fp} |`
      )
    );
  }

  lines.push('');

  return new Response(lines.join('\n'), {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
