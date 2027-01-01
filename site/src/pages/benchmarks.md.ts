import type { APIRoute } from 'astro';
import { loadBenchmarkResults } from '../lib/action-meta';
import { REPO_URL } from '../lib/paths';

export const GET: APIRoute = () => {
  const results = loadBenchmarkResults();
  const lines: string[] = [
    '# Open Detection Benchmarks',
    '',
    `Corpus: ${REPO_URL}/tree/main/site/benchmarks`,
    '',
  ];

  if (results) {
    lines.push(
      `Generated: ${results.generated_at} | Total corpus: ${results.corpus_total_cases} SQL cases | PostgreSQL: ${results.by_pg_version.map((r) => r.pg_version).join(', ')}`,
      ''
    );

    for (const run of results.by_pg_version) {
      lines.push(
        `## PostgreSQL ${run.pg_major} (${run.pg_version} - ${run.total_cases} cases: ${run.unsafe_cases} unsafe, ${run.safe_cases} safe)`,
        '',
        '| Tool | Version | Class | TP | FP | FN | TN | Err | Precision | Recall | F1 | Wall |',
        '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |'
      );
      for (const row of run.tools) {
        lines.push(
          `| ${row.tool} | ${row.version} | ${row.guarantee_class} | ${row.true_positives} | ${row.false_positives} | ${row.false_negatives} | ${row.true_negatives} | ${row.errors} | ${row.precision_pct.toFixed(1)}% | ${row.recall_pct.toFixed(1)}% | ${row.f1_pct.toFixed(1)}% | ${row.wall_seconds.toFixed(1)}s |`
        );
      }
      lines.push('');
    }
  }

  lines.push(
    '## Reproduction',
    '',
    '1. `./site/benchmarks/scripts/install-postgres.sh`',
    '2. `./site/benchmarks/scripts/install-tools.sh`',
    '3. `./site/benchmarks/scripts/pg-cluster.sh start all`',
    '4. `python3 ./site/benchmarks/scripts/run-benchmarks.py 15 18 19`',
    '5. `./site/benchmarks/scripts/pg-cluster.sh stop all`',
    ''
  );

  return new Response(lines.join('\n'), {
    headers: { 'Content-Type': 'text/markdown; charset=utf-8' },
  });
};
