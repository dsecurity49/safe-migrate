import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..', '..');
const repoRoot = path.resolve(siteDir, '..');

export interface ActionInput {
  name: string;
  description: string;
  required: boolean;
  defaultValue: string;
}

export interface ActionOutput {
  name: string;
  description: string;
}

export interface ActionMeta {
  inputs: ActionInput[];
  outputs: ActionOutput[];
}

function unquote(val: string): string {
  const trimmed = val.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function loadActionMeta(): ActionMeta {
  const raw = fs.readFileSync(path.join(repoRoot, 'action.yml'), 'utf8');
  const lines = raw.replace(/\r\n/g, '\n').split('\n');

  const inputs: ActionInput[] = [];
  const outputs: ActionOutput[] = [];

  let section: 'none' | 'inputs' | 'outputs' = 'none';
  let currentInput: ActionInput | null = null;
  let currentOutput: ActionOutput | null = null;

  for (const line of lines) {
    if (/^[a-zA-Z0-9_-]+:/.test(line)) {
      if (currentInput) {
        inputs.push(currentInput);
        currentInput = null;
      }
      if (currentOutput) {
        outputs.push(currentOutput);
        currentOutput = null;
      }
      if (line.startsWith('inputs:')) section = 'inputs';
      else if (line.startsWith('outputs:')) section = 'outputs';
      else section = 'none';
      continue;
    }

    if (section === 'inputs') {
      const keyMatch = /^  ([a-zA-Z0-9_-]+):\s*$/.exec(line);
      if (keyMatch) {
        if (currentInput) inputs.push(currentInput);
        currentInput = {
          name: keyMatch[1],
          description: '',
          required: false,
          defaultValue: '',
        };
        continue;
      }
      if (currentInput) {
        const propMatch = /^    (description|required|default):\s*(.*)$/.exec(line);
        if (propMatch) {
          const [, prop, value] = propMatch;
          if (prop === 'description') currentInput.description = unquote(value);
          else if (prop === 'required') currentInput.required = unquote(value) === 'true';
          else if (prop === 'default') currentInput.defaultValue = unquote(value);
        }
      }
    } else if (section === 'outputs') {
      const keyMatch = /^  ([a-zA-Z0-9_-]+):\s*$/.exec(line);
      if (keyMatch) {
        if (currentOutput) outputs.push(currentOutput);
        currentOutput = {
          name: keyMatch[1],
          description: '',
        };
        continue;
      }
      if (currentOutput) {
        const propMatch = /^    description:\s*(.*)$/.exec(line);
        if (propMatch) {
          currentOutput.description = unquote(propMatch[1]);
        }
      }
    }
  }

  if (currentInput) inputs.push(currentInput);
  if (currentOutput) outputs.push(currentOutput);

  return { inputs, outputs };
}

export interface BenchmarkGateMetrics {
  evaluated: number;
  errors: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  precision_pct: number;
  recall_pct: number;
  corpus_recall_pct: number;
  f1_pct: number;
  avg_ms: number;
}

export interface BenchmarkToolRow extends BenchmarkGateMetrics {
  tool: string;
  version: string;
  guarantee_class: string;
  scoring_rule: string;
  any_finding_scoring_rule: string;
  wall_seconds: number;
  any_finding: BenchmarkGateMetrics;
}

export interface BenchmarkPgRun {
  pg_major: number;
  pg_version: string;
  sync_ms: number;
  total_cases: number;
  unsafe_cases: number;
  safe_cases: number;
  tools: BenchmarkToolRow[];
}

export interface BenchmarkResults {
  generated_at: string;
  corpus_total_cases: number;
  pg_version: string;
  total_cases: number;
  tool_versions: Record<string, string>;
  tools: BenchmarkToolRow[];
  by_pg_version: BenchmarkPgRun[];
}

export function loadBenchmarkResults(): BenchmarkResults | null {
  const resultsPath = path.join(siteDir, 'benchmarks', 'results.json');
  if (!fs.existsSync(resultsPath)) return null;
  return JSON.parse(fs.readFileSync(resultsPath, 'utf8')) as BenchmarkResults;
}
