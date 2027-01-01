import { EditorState } from '@codemirror/state';
import { EditorView, keymap, lineNumbers, highlightActiveLine, drawSelection } from '@codemirror/view';
import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import { bracketMatching, syntaxHighlighting, HighlightStyle } from '@codemirror/language';
import { sql, PostgreSQL } from '@codemirror/lang-sql';
import { tags } from '@lezer/highlight';
import { decodeShareHash, encodeShareHash } from '../lib/share-url';
import { bindTablistKeyboard, syncTabSelection } from '../lib/tabs';

interface BootstrapData {
  baseUrl: string;
  repoUrl: string;
  scenarios: Record<string, { sql: string; filename: string; defaultPreset: string }>;
  rules: Record<string, { sql: string; title: string }>;
}

interface Violation {
  rule_id?: string;
  tier?: string;
  certainty?: string;
  reason?: string;
  recipe?: string;
  location?: { line?: number; column?: number };
}

interface AnalyzeResponse {
  verdict: string;
  should_halt: boolean;
  recommendation: string;
  preset: string;
  effective_pg_version: number | null;
  markdown: string;
  report_json: {
    confidence?: string;
    violations?: Violation[];
    not_evaluated?: Array<string | { rule_id?: string; check?: string; cause?: string; recipe?: string; reason?: string; summary?: string }>;
  };
}

const sqlHighlight = HighlightStyle.define([
  { tag: tags.keyword, color: 'var(--accent)', fontWeight: '600' },
  { tag: [tags.string, tags.special(tags.string)], color: 'var(--status-safe)' },
  { tag: [tags.number, tags.bool], color: 'var(--status-warn)' },
  { tag: tags.comment, color: 'var(--text-muted)', fontStyle: 'italic' },
  { tag: [tags.operator, tags.punctuation], color: 'var(--text-secondary)' },
]);

const editorTheme = EditorView.theme({
  '&': {
    backgroundColor: 'var(--surface-1)',
    color: 'var(--text-primary)',
    fontFamily: 'var(--font-mono)',
    fontSize: '0.9rem',
    minHeight: '300px',
    maxHeight: '520px',
  },
  '.cm-scroller': {
    overflow: 'auto',
    fontFamily: 'var(--font-mono)',
    lineHeight: '1.55',
  },
  '.cm-content': {
    padding: '12px 0',
    caretColor: 'var(--accent)',
  },
  '.cm-gutters': {
    backgroundColor: 'var(--surface-2)',
    color: 'var(--text-muted)',
    borderRight: '1px solid var(--border-subtle)',
  },
  '.cm-activeLine': {
    backgroundColor: 'color-mix(in srgb, var(--surface-2) 55%, transparent)',
  },
  '.cm-selectionBackground, ::selection': {
    backgroundColor: 'color-mix(in srgb, var(--accent) 28%, transparent)',
  },
  '&.cm-focused': {
    outline: 'none',
  },
});

function clearEl(el: HTMLElement) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function makeBadgeClass(verdict: string): string {
  const upper = verdict.toUpperCase();
  if (upper === 'HALT') return 'badge badge-halt';
  if (upper === 'SAFE') return 'badge badge-safe';
  return 'badge badge-warn';
}

function makeTierClass(tier: string): string {
  if (tier === 'Tier1') return 'badge badge-halt';
  if (tier === 'Tier2') return 'badge badge-warn';
  return 'badge badge-safe';
}

const copyTimers = new WeakMap<HTMLButtonElement, number>();

async function copyText(text: string, btn: HTMLButtonElement, idleLabel: string) {
  const labelEl = btn.querySelector('.code-action-label');
  const prev = copyTimers.get(btn);
  if (prev) window.clearTimeout(prev);

  const setLabel = (val: string) => {
    if (labelEl) labelEl.textContent = val;
    else btn.textContent = val;
  };

  try {
    await navigator.clipboard.writeText(text);
    btn.dataset.state = 'copied';
    setLabel('Copied');
    copyTimers.set(
      btn,
      window.setTimeout(() => {
        delete btn.dataset.state;
        setLabel(idleLabel);
      }, 1500)
    );
  } catch {
    btn.dataset.state = 'failed';
    setLabel('Copy failed');
    copyTimers.set(
      btn,
      window.setTimeout(() => {
        delete btn.dataset.state;
        setLabel(idleLabel);
      }, 1500)
    );
  }
}

function initPlayground() {
  const bootstrapEl = document.getElementById('playground-bootstrap');
  const editorHost = document.getElementById('cm-editor-host');
  if (!bootstrapEl || !editorHost) return;

  const bootstrap = JSON.parse(bootstrapEl.textContent || '{}') as BootstrapData;

  const presetSelect = document.getElementById('pg-preset-select') as HTMLSelectElement | null;
  const pgVersionSelect = document.getElementById('pg-version-select') as HTMLSelectElement | null;
  const configInput = document.getElementById('pg-config-input') as HTMLTextAreaElement | null;
  const fileInput = document.getElementById('pg-file-input') as HTMLInputElement | null;
  const dropZone = document.getElementById('pg-drop-zone') as HTMLElement | null;
  const statusLine = document.getElementById('pg-status-line') as HTMLElement | null;

  const verdictPanel = document.getElementById('pg-panel-verdict') as HTMLElement | null;
  const jsonPanel = document.getElementById('pg-panel-json') as HTMLElement | null;
  const markdownPanel = document.getElementById('pg-panel-markdown') as HTMLElement | null;
  const notEvalPanel = document.getElementById('pg-panel-not-evaluated') as HTMLElement | null;

  const cliCmdEl = document.getElementById('pg-cli-cmd') as HTMLElement | null;
  const copyCliBtn = document.getElementById('pg-copy-cli') as HTMLButtonElement | null;
  const copyTomlBtn = document.getElementById('pg-copy-toml') as HTMLButtonElement | null;
  const copyPrBtn = document.getElementById('pg-copy-pr') as HTMLButtonElement | null;
  const shareBtn = document.getElementById('pg-share-btn') as HTMLButtonElement | null;
  const issueLink = document.getElementById('pg-issue-link') as HTMLAnchorElement | null;
  const countVerdictEl = document.getElementById('pg-count-verdict') as HTMLElement | null;
  const countNotEvalEl = document.getElementById('pg-count-noteval') as HTMLElement | null;

  let currentFilename = 'migration.sql';
  let lastResponse: AnalyzeResponse | null = null;
  let workerReady = false;
  let requestCounter = 0;
  let latestDispatchedId = 0;
  let debounceTimer: number | null = null;

  const defaultSql =
    bootstrap.scenarios['create-index']?.sql ||
    "SET lock_timeout = '2s';\nSET statement_timeout = '5s';\nCREATE INDEX orders_user_id_idx ON public.orders (user_id);";

  const view = new EditorView({
    state: EditorState.create({
      doc: defaultSql,
      extensions: [
        lineNumbers(),
        highlightActiveLine(),
        drawSelection(),
        history(),
        bracketMatching(),
        sql({ dialect: PostgreSQL }),
        syntaxHighlighting(sqlHighlight),
        editorTheme,
        keymap.of([
          {
            key: 'Mod-Enter',
            run: () => {
              scheduleAnalyze(0);
              return true;
            },
          },
          ...defaultKeymap,
          ...historyKeymap,
        ]),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            scheduleAnalyze(120);
          }
        }),
      ],
    }),
    parent: editorHost,
  });

  function setEditorSql(nextSql: string) {
    view.dispatch({
      changes: { from: 0, to: view.state.doc.length, insert: nextSql },
    });
  }

  function currentPreset(): string {
    return presetSelect?.value || 'demo_10m';
  }

  function currentPgVersion(): number {
    return Number(pgVersionSelect?.value || '16') || 16;
  }

  function currentConfigToml(): string {
    return configInput?.value || '';
  }

  function shellQuote(value: string): string {
    if (/^[A-Za-z0-9._/@:-]+$/.test(value)) return value;
    return `'${value.replace(/'/g, "'\\''")}'`;
  }

  function setSelectIfValid(select: HTMLSelectElement | null, value: string): boolean {
    if (!select) return false;
    const valid = Array.from(select.options).some((opt) => opt.value === value);
    if (valid) select.value = value;
    return valid;
  }

  function buildCliCommand(): string {
    const preset = currentPreset();
    const pgVersionNum = currentPgVersion() * 10000;
    const parts = ['safe-migrate lint', `-f ${shellQuote(currentFilename)}`];
    if (preset === 'none') {
      parts.push('--no-cache');
    } else {
      parts.push('--cache .safe-migrate.cache');
    }
    parts.push(`--assume-pg-version ${pgVersionNum}`);
    if (currentConfigToml().trim()) {
      parts.push('--config safe-migrate.toml');
    }
    return parts.join(' ');
  }

  function buildMinimalToml(): string {
    const pgLine = `assume_pg_version = ${currentPgVersion() * 10000}`;
    const custom = currentConfigToml().trim();
    if (!custom) return `${pgLine}\n`;
    const lines = custom.split(/\r?\n/);
    const pgKeyRe = /^\s*(?:assume_pg_version|"assume_pg_version"|'assume_pg_version')\s*=/;
    const tableHeaderRe = /^\s*\[/;
    for (let i = 0; i < lines.length; i++) {
      if (tableHeaderRe.test(lines[i])) break;
      if (pgKeyRe.test(lines[i])) {
        lines[i] = pgLine;
        return `${lines.join('\n')}\n`;
      }
    }
    return `${pgLine}\n${custom}\n`;
  }

  function syncCommandStrip() {
    if (cliCmdEl) {
      cliCmdEl.textContent = buildCliCommand();
    }
  }

  function setStatus(text: string, tone: 'neutral' | 'ready' | 'error' = 'neutral') {
    if (!statusLine) return;
    statusLine.textContent = text;
    statusLine.classList.toggle('is-ready', tone === 'ready');
    statusLine.classList.toggle('is-error', tone === 'error');
  }

  // Output tab switcher
  const tabBtns = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-pg-tab]'));
  const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('[data-pg-panel]'));
  function activateOutputTab(btn: HTMLButtonElement) {
    const target = btn.getAttribute('data-pg-tab');
    syncTabSelection(tabBtns, btn);
    tabPanels.forEach((p) => {
      p.hidden = p.getAttribute('data-pg-panel') !== target;
    });
  }
  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => activateOutputTab(btn));
  });
  bindTablistKeyboard(tabBtns, activateOutputTab);

  function renderResponse(res: AnalyzeResponse, elapsedMs: number) {
    lastResponse = res;
    syncCommandStrip();
    if (copyPrBtn) copyPrBtn.disabled = !res.markdown;

    const violationCount = Array.isArray(res.report_json?.violations)
      ? res.report_json.violations.length
      : 0;
    const notEvalCount = Array.isArray(res.report_json?.not_evaluated)
      ? res.report_json.not_evaluated.length
      : 0;
    if (countVerdictEl) {
      countVerdictEl.textContent = String(violationCount);
      countVerdictEl.hidden = violationCount === 0;
    }
    if (countNotEvalEl) {
      countNotEvalEl.textContent = String(notEvalCount);
      countNotEvalEl.hidden = notEvalCount === 0;
    }

    // 1. Verdict & Recipe panel (strictly textContent + DOM nodes)
    if (verdictPanel) {
      clearEl(verdictPanel);

      const header = document.createElement('div');
      header.className = 'pg-verdict-head';

      const badge = document.createElement('span');
      badge.className = makeBadgeClass(res.verdict);
      badge.textContent = res.verdict;
      header.appendChild(badge);

      const meta = document.createElement('span');
      meta.className = 'mono pg-verdict-meta';
      const exitCode = res.should_halt ? 2 : 0;
      const conf = res.report_json?.confidence || 'Unknown';
      meta.textContent = `exit ${exitCode} · confidence ${conf} · ${elapsedMs.toFixed(1)} ms`;
      header.appendChild(meta);

      verdictPanel.appendChild(header);

      if (res.recommendation) {
        const rec = document.createElement('p');
        rec.className = 'pg-rec';
        rec.textContent = res.recommendation;
        verdictPanel.appendChild(rec);
      }

      const violations = Array.isArray(res.report_json?.violations)
        ? res.report_json.violations
        : [];

      if (violations.length === 0) {
        const ok = document.createElement('p');
        ok.className = 'pg-empty';
        ok.textContent = 'No findings for this SQL and schema preset.';
        verdictPanel.appendChild(ok);
      } else {
        const list = document.createElement('div');
        list.className = 'pg-violation-list';

        for (const v of violations) {
          const card = document.createElement('div');
          card.className = 'pg-violation-card';

          const top = document.createElement('div');
          top.className = 'pg-violation-top';

          const tierBadge = document.createElement('span');
          tierBadge.className = makeTierClass(v.tier || '');
          tierBadge.textContent = v.tier || 'Info';
          top.appendChild(tierBadge);

          const ruleId = v.rule_id || 'rule';
          const link = document.createElement('a');
          link.className = 'mono pg-rule-link';
          link.href = `${bootstrap.baseUrl}rules/${encodeURIComponent(ruleId)}/`;
          link.textContent = ruleId;
          top.appendChild(link);

          if (v.location?.line) {
            const loc = document.createElement('span');
            loc.className = 'mono pg-loc';
            loc.textContent = `line ${v.location.line}`;
            top.appendChild(loc);
          }

          card.appendChild(top);

          if (v.reason) {
            const reason = document.createElement('p');
            reason.className = 'pg-violation-reason';
            reason.textContent = v.reason;
            card.appendChild(reason);
          }

          if (v.recipe) {
            const recipe = document.createElement('p');
            recipe.className = 'pg-violation-recipe';
            recipe.textContent = `Fix: ${v.recipe}`;
            card.appendChild(recipe);
          }

          list.appendChild(card);
        }
        verdictPanel.appendChild(list);
      }
    }

    // 2. JSON v3 panel
    if (jsonPanel) {
      clearEl(jsonPanel);
      const pre = document.createElement('pre');
      pre.className = 'pg-raw-pre';
      pre.textContent = JSON.stringify(res.report_json, null, 2);
      jsonPanel.appendChild(pre);
    }

    // 3. Markdown PR panel
    if (markdownPanel) {
      clearEl(markdownPanel);
      const pre = document.createElement('pre');
      pre.className = 'pg-raw-pre';
      pre.textContent = res.markdown;
      markdownPanel.appendChild(pre);
    }

    // 4. Checks not evaluated panel
    if (notEvalPanel) {
      clearEl(notEvalPanel);
      const items = Array.isArray(res.report_json?.not_evaluated)
        ? res.report_json.not_evaluated
        : [];
      if (items.length === 0) {
        const p = document.createElement('p');
        p.className = 'pg-empty';
        p.textContent = 'All checks ran against this baseline.';
        notEvalPanel.appendChild(p);
      } else {
        const ul = document.createElement('ul');
        ul.className = 'pg-noteval-list';
        for (const item of items) {
          const li = document.createElement('li');
          if (typeof item === 'string') {
            li.textContent = item;
          } else {
            const label = item.rule_id || item.check || 'check';
            const detailParts = [item.cause, item.recipe].filter(Boolean);
            const reason =
              detailParts.length > 0
                ? detailParts.join(' - ')
                : item.reason || item.summary || '';
            li.textContent = reason ? `${label}: ${reason}` : label;
          }
          ul.appendChild(li);
        }
        notEvalPanel.appendChild(ul);
      }
    }
  }

  function renderError(message: string) {
    lastResponse = null;
    if (copyPrBtn) copyPrBtn.disabled = true;
    if (countVerdictEl) countVerdictEl.hidden = true;
    if (countNotEvalEl) countNotEvalEl.hidden = true;
    if (jsonPanel) clearEl(jsonPanel);
    if (markdownPanel) clearEl(markdownPanel);
    if (notEvalPanel) clearEl(notEvalPanel);
    if (!verdictPanel) return;
    clearEl(verdictPanel);
    const p = document.createElement('p');
    p.className = 'pg-error';
    p.textContent = message;
    verdictPanel.appendChild(p);
  }

  // Dedicated Web Worker for WASM (with respawn on crash)
  let worker: Worker | null = null;
  let workerCrashed = false;

  function renderWorkerCrash(message: string) {
    renderError(message);
    if (!verdictPanel) return;
    const errEl = verdictPanel.firstChild;
    const wrap = document.createElement('div');
    wrap.className = 'pg-error-wrap';
    if (errEl) wrap.appendChild(errEl);
    const retryBtn = document.createElement('button');
    retryBtn.type = 'button';
    retryBtn.className = 'control-btn';
    retryBtn.textContent = 'Restart analyzer';
    retryBtn.addEventListener('click', () => {
      spawnWorker();
    });
    wrap.appendChild(retryBtn);
    verdictPanel.appendChild(wrap);
  }

  function spawnWorker() {
    if (worker) {
      worker.terminate();
      worker = null;
    }
    workerReady = false;
    workerCrashed = false;
    setStatus('Loading WebAssembly analyzer...');

    const nextWorker = new Worker(new URL('./playground-worker.ts', import.meta.url), {
      type: 'module',
    });
    worker = nextWorker;

    nextWorker.addEventListener('message', (event) => {
      if (nextWorker !== worker) return;
      const msg = event.data;
      if (msg.type === 'ready') {
        workerReady = true;
        setStatus(`WASM v${msg.version} ready · 0 bytes uploaded`, 'ready');
        dispatchAnalyze();
        return;
      }
      if (msg.type === 'init-error') {
        workerReady = false;
        setStatus('WASM module not built in this preview', 'error');
        renderError(msg.message);
        return;
      }
      if (msg.type === 'result' && msg.id === latestDispatchedId) {
        renderResponse(msg.response as AnalyzeResponse, Number(msg.elapsedMs || 0));
        return;
      }
      if (msg.type === 'error' && msg.id === latestDispatchedId) {
        renderError(String(msg.message || 'Analysis failed.'));
      }
    });

    nextWorker.addEventListener('error', (event) => {
      if (nextWorker !== worker) return;
      event.preventDefault();
      workerReady = false;
      workerCrashed = true;
      setStatus('Analyzer worker crashed', 'error');
      renderWorkerCrash(
        event.message || 'The WebAssembly analyzer worker encountered an unexpected error.'
      );
    });

    nextWorker.addEventListener('messageerror', () => {
      if (nextWorker !== worker) return;
      setStatus('Analyzer worker communication error', 'error');
      renderError('Failed to decode response from the WebAssembly analyzer worker.');
    });

    nextWorker.postMessage({ type: 'init', baseUrl: bootstrap.baseUrl });
  }

  function dispatchAnalyze() {
    if (workerCrashed) {
      spawnWorker();
      return;
    }
    if (!workerReady || !worker) return;
    requestCounter += 1;
    latestDispatchedId = requestCounter;
    syncCommandStrip();
    worker.postMessage({
      type: 'analyze',
      id: latestDispatchedId,
      request: {
        sql: view.state.doc.toString(),
        filename: currentFilename,
        preset: currentPreset(),
        pg_version: currentPgVersion(),
        config_toml: currentConfigToml(),
      },
    });
  }

  function scheduleAnalyze(delayMs: number) {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    // Invalidate any in-flight worker result before the next run dispatches.
    requestCounter += 1;
    latestDispatchedId = requestCounter;
    syncCommandStrip();
    if (delayMs === 0) {
      dispatchAnalyze();
      return;
    }
    debounceTimer = window.setTimeout(() => {
      debounceTimer = null;
      dispatchAnalyze();
    }, delayMs);
  }

  // Load initial state from #v1: hash or query params
  async function hydrateFromUrl() {
    const hash = window.location.hash;
    if (hash.startsWith('#v1:')) {
      try {
        const decoded = await decodeShareHash(hash);
        if (decoded) {
          setEditorSql(decoded.sql);
          setSelectIfValid(presetSelect, decoded.preset);
          setSelectIfValid(pgVersionSelect, String(decoded.pg_version));
          if (configInput && decoded.config_toml) {
            configInput.value = decoded.config_toml;
            configInput.closest('details')?.setAttribute('open', '');
          }
          setStatus('Loaded shared migration from URL');
          return;
        }
      } catch (err) {
        setStatus(err instanceof Error ? err.message : 'Could not decode share URL');
      }
    }

    const params = new URLSearchParams(window.location.search);
    const ruleId = params.get('rule');
    if (ruleId && bootstrap.rules[ruleId]) {
      setEditorSql(bootstrap.rules[ruleId].sql);
      currentFilename = `${ruleId}.sql`;
      setSelectIfValid(presetSelect, 'rules_catalog');
      return;
    }

    const scenarioId = params.get('scenario');
    if (scenarioId && bootstrap.scenarios[scenarioId]) {
      const sc = bootstrap.scenarios[scenarioId];
      setEditorSql(sc.sql);
      currentFilename = sc.filename;
      const presetParam = params.get('preset');
      if (!presetParam || !setSelectIfValid(presetSelect, presetParam)) {
        setSelectIfValid(presetSelect, sc.defaultPreset);
      }
    }
  }

  presetSelect?.addEventListener('change', () => scheduleAnalyze(0));
  pgVersionSelect?.addEventListener('change', () => scheduleAnalyze(0));
  configInput?.addEventListener('input', () => scheduleAnalyze(160));

  // Local .sql file drop & picker (FileReader, 0 bytes uploaded)
  let fileReadSeq = 0;

  function loadSqlFile(file: File) {
    if (file.size > 512 * 1024) {
      setStatus('File is larger than 512 KB; please run the CLI locally for very large files.');
      return;
    }
    const seq = ++fileReadSeq;
    const reader = new FileReader();
    reader.onload = () => {
      if (seq !== fileReadSeq) return;
      if (typeof reader.result === 'string') {
        currentFilename = file.name || 'migration.sql';
        setEditorSql(reader.result);
        setStatus(`Loaded ${currentFilename} locally (0 bytes uploaded)`);
        scheduleAnalyze(0);
      }
    };
    reader.onerror = () => {
      if (seq !== fileReadSeq) return;
      setStatus(`Failed to read ${file.name || 'file'}.`);
    };
    reader.readAsText(file);
  }

  fileInput?.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (file) loadSqlFile(file);
    fileInput.value = '';
  });

  if (dropZone) {
    dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropZone.classList.add('is-dragging');
    });
    dropZone.addEventListener('dragleave', (e) => {
      if (!dropZone.contains(e.relatedTarget as Node | null)) {
        dropZone.classList.remove('is-dragging');
      }
    });
    dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropZone.classList.remove('is-dragging');
      const file = e.dataTransfer?.files?.[0];
      if (file) loadSqlFile(file);
    });
  }

  // Copy buttons & Share URL
  copyCliBtn?.addEventListener('click', () => {
    copyText(buildCliCommand(), copyCliBtn, 'Copy CLI');
  });

  copyTomlBtn?.addEventListener('click', () => {
    copyText(buildMinimalToml(), copyTomlBtn, 'Copy toml');
  });

  copyPrBtn?.addEventListener('click', () => {
    const md = lastResponse?.markdown || '';
    if (md) copyText(md, copyPrBtn, 'Copy PR Comment');
  });

  async function buildCurrentShareUrl(): Promise<string> {
    const hash = await encodeShareHash({
      sql: view.state.doc.toString(),
      preset: currentPreset(),
      pg_version: currentPgVersion(),
      config_toml: currentConfigToml().trim() || undefined,
    });
    const url = new URL(window.location.href);
    url.search = '';
    url.hash = hash;
    return url.toString();
  }

  shareBtn?.addEventListener('click', async () => {
    try {
      const shareUrl = await buildCurrentShareUrl();
      try {
        window.history.replaceState(null, '', shareUrl);
      } catch {
        // Safari rate-limit safe: ignore replaceState throttling.
      }
      await copyText(shareUrl, shareBtn, 'Share URL');
      if (issueLink) {
        const title = encodeURIComponent('Playground repro: unexpected lint result');
        const body = encodeURIComponent(`Repro link:\n${shareUrl}\n\nExpected behavior:\n`);
        issueLink.href = `${bootstrap.repoUrl}/issues/new?title=${title}&body=${body}`;
      }
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'Could not create share URL');
    }
  });

  window.addEventListener('pagehide', (event) => {
    if (event.persisted) return;
    if (worker) {
      worker.terminate();
      worker = null;
    }
    view.destroy();
  });

  hydrateFromUrl().finally(() => {
    syncCommandStrip();
    spawnWorker();
  });
}

initPlayground();
