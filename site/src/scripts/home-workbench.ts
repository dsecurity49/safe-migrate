import { bindTablistKeyboard, syncTabSelection } from '../lib/tabs';

interface ViolationSummary {
  rule_id: string;
  tier: string;
  certainty: string;
  reason: string;
  recipe?: string | null;
  line?: number | null;
}

interface NotEvaluatedItem {
  label: string;
  reason: string;
}

interface RunSnapshot {
  verdict: string;
  confidence: string;
  should_halt: boolean;
  exit_code: number;
  recommendation: string;
  violations: ViolationSummary[];
  not_evaluated: NotEvaluatedItem[];
  markdown: string;
}

interface ScenarioOutput {
  id: string;
  label: string;
  filename: string;
  caption: string;
  sql: string;
  runs: Record<string, RunSnapshot>;
}

interface HeroPayload {
  baseUrl: string;
  stops: Array<{ id: string; label: string; rows: number | null }>;
  scenarios: ScenarioOutput[];
}

function clearEl(el: HTMLElement) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function verdictBadgeClass(verdict: string): string {
  const upper = verdict.toUpperCase();
  if (upper === 'HALT') return 'badge badge-halt';
  if (upper === 'SAFE') return 'badge badge-safe';
  return 'badge badge-warn';
}

function tierBadgeClass(tier: string): string {
  if (tier === 'Tier1') return 'badge badge-halt';
  if (tier === 'Tier2') return 'badge badge-warn';
  return 'badge badge-safe';
}

function initInstallBar() {
  const STORAGE_KEY = 'safe-migrate-install-tab';
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-install-tab]'));
  const panelEl = document.getElementById('install-panel');
  const codeEl = document.getElementById('install-cmd-code') as HTMLElement | null;
  const noteEl = document.getElementById('install-cmd-note') as HTMLElement | null;
  const copyBtn = document.getElementById('install-copy-btn') as HTMLButtonElement | null;
  if (!tabs.length || !codeEl) return;

  function selectTab(id: string) {
    const target = tabs.find((btn) => btn.getAttribute('data-install-tab') === id) || tabs[0];
    syncTabSelection(tabs, target);
    if (panelEl && target.id) panelEl.setAttribute('aria-labelledby', target.id);
    const cmd = target.getAttribute('data-cmd') || '';
    const note = target.getAttribute('data-note') || '';
    codeEl!.textContent = cmd;
    if (noteEl) noteEl.textContent = note;
    try {
      localStorage.setItem(STORAGE_KEY, target.getAttribute('data-install-tab') || 'npx');
    } catch {
      // Ignore storage failures in private browsing.
    }
  }

  let initial = 'npx';
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved) initial = saved;
  } catch {
    // Default to npx.
  }
  selectTab(initial);

  tabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      selectTab(btn.getAttribute('data-install-tab') || 'npx');
    });
  });
  bindTablistKeyboard(tabs, (tab) => {
    selectTab(tab.getAttribute('data-install-tab') || 'npx');
  });

  let copyTimer: number | undefined;
  copyBtn?.addEventListener('click', async () => {
    const text = codeEl.textContent || '';
    const labelEl = copyBtn.querySelector('.code-action-label');
    if (copyTimer) window.clearTimeout(copyTimer);
    try {
      await navigator.clipboard.writeText(text);
      copyBtn.dataset.state = 'copied';
      if (labelEl) labelEl.textContent = 'Copied';
      copyTimer = window.setTimeout(() => {
        delete copyBtn.dataset.state;
        if (labelEl) labelEl.textContent = 'Copy';
      }, 1400);
    } catch {
      copyBtn.dataset.state = 'failed';
      if (labelEl) labelEl.textContent = 'Failed';
      copyTimer = window.setTimeout(() => {
        delete copyBtn.dataset.state;
        if (labelEl) labelEl.textContent = 'Copy';
      }, 1500);
    }
  });
}

function initCiTabs() {
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-home-ci-tab]'));
  const panels = Array.from(document.querySelectorAll<HTMLElement>('[data-home-ci-panel]'));
  if (!tabs.length) return;

  function activate(btn: HTMLButtonElement) {
    const target = btn.getAttribute('data-home-ci-tab');
    syncTabSelection(tabs, btn);
    panels.forEach((p) => {
      p.hidden = p.getAttribute('data-home-ci-panel') !== target;
    });
  }

  tabs.forEach((btn) => {
    btn.addEventListener('click', () => activate(btn));
  });
  bindTablistKeyboard(tabs, activate);
}

function initHeroWorkbench() {
  const dataEl = document.getElementById('hero-workbench-data');
  if (!dataEl) return;

  const data = JSON.parse(dataEl.textContent || '{}') as HeroPayload;
  if (!Array.isArray(data.scenarios) || data.scenarios.length === 0) return;

  const scenarioBtns = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-wb-scenario]'));
  const wbPanel = document.getElementById('wb-panel');
  const stopBtns = document.querySelectorAll<HTMLButtonElement>('[data-wb-stop]');
  const rowSlider = document.getElementById('wb-row-slider') as HTMLInputElement | null;
  const sliderValueEl = document.getElementById('wb-slider-value') as HTMLElement | null;
  const soundToggleBtn = document.getElementById('wb-sound-toggle') as HTMLButtonElement | null;
  const sqlCodeEl = document.getElementById('wb-sql-code') as HTMLElement | null;
  const filenameEl = document.getElementById('wb-filename') as HTMLElement | null;
  const captionEl = document.getElementById('wb-caption') as HTMLElement | null;
  const verdictBadgeEl = document.getElementById('wb-verdict-badge') as HTMLElement | null;
  const metaEl = document.getElementById('wb-meta') as HTMLElement | null;
  const findingsHost = document.getElementById('wb-findings') as HTMLElement | null;
  const rawToggleBtn = document.getElementById('wb-raw-toggle') as HTMLButtonElement | null;
  const rawWrap = document.getElementById('wb-raw-wrap') as HTMLElement | null;
  const rawPre = document.getElementById('wb-raw-pre') as HTMLElement | null;
  const openPlaygroundLink = document.getElementById('wb-open-playground') as HTMLAnchorElement | null;

  let activeScenarioId = data.scenarios[0].id;
  let activeStopId = 'demo_10m';
  let showRaw = false;

  function render() {
    const scenario = data.scenarios.find((s) => s.id === activeScenarioId) || data.scenarios[0];
    const run = scenario.runs[activeStopId] || scenario.runs.demo_10m;

    const activeScenarioBtn =
      scenarioBtns.find((btn) => btn.getAttribute('data-wb-scenario') === scenario.id) ||
      scenarioBtns[0];
    if (activeScenarioBtn) {
      syncTabSelection(scenarioBtns, activeScenarioBtn);
      if (wbPanel && activeScenarioBtn.id) {
        wbPanel.setAttribute('aria-labelledby', activeScenarioBtn.id);
      }
    }
    const stopIdx = Math.max(
      0,
      data.stops.findIndex((s) => s.id === activeStopId)
    );
    const activeStopObj = data.stops[stopIdx] || data.stops[data.stops.length - 1];
    if (rowSlider) {
      rowSlider.value = String(stopIdx);
      rowSlider.dataset.step = String(stopIdx);
      rowSlider.setAttribute('aria-valuetext', activeStopObj.label);
    }
    if (sliderValueEl) {
      sliderValueEl.textContent = activeStopObj.label;
    }
    stopBtns.forEach((btn) => {
      btn.setAttribute(
        'aria-pressed',
        btn.getAttribute('data-wb-stop') === activeStopId ? 'true' : 'false'
      );
    });

    if (sqlCodeEl) sqlCodeEl.textContent = scenario.sql;
    if (filenameEl) filenameEl.textContent = scenario.filename;
    if (captionEl) captionEl.textContent = scenario.caption;

    if (verdictBadgeEl) {
      verdictBadgeEl.className = verdictBadgeClass(run.verdict);
      verdictBadgeEl.textContent = run.verdict;
    }

    if (metaEl) {
      const stopLabel =
        data.stops.find((s) => s.id === activeStopId)?.label || activeStopId;
      metaEl.textContent = `exit ${run.exit_code} · ${stopLabel} · confidence ${run.confidence}`;
    }

    if (openPlaygroundLink) {
      openPlaygroundLink.href = `${data.baseUrl}playground/?scenario=${encodeURIComponent(
        scenario.id
      )}&preset=${encodeURIComponent(activeStopId)}`;
    }

    if (rawPre) {
      rawPre.textContent = run.markdown;
    }
    if (rawWrap) {
      rawWrap.hidden = !showRaw;
    }
    if (rawToggleBtn) {
      rawToggleBtn.textContent = showRaw ? 'Hide raw PR output' : 'Show raw PR output';
    }

    if (findingsHost) {
      clearEl(findingsHost);

      if (run.violations.length === 0 && run.not_evaluated.length === 0) {
        const ok = document.createElement('p');
        ok.className = 'wb-clean';
        ok.textContent = 'No blocking issues at this table size.';
        findingsHost.appendChild(ok);
      }

      if (run.violations.length > 0) {
        const list = document.createElement('div');
        list.className = 'wb-list';
        for (const v of run.violations.slice(0, 4)) {
          const item = document.createElement('div');
          const tierMod =
            v.tier === 'Tier1' ? 'wb-item-halt' : v.tier === 'Tier2' ? 'wb-item-warn' : 'wb-item-safe';
          item.className = `wb-item ${tierMod}`;

          const row = document.createElement('div');
          row.className = 'wb-item-head';

          const tier = document.createElement('span');
          tier.className = tierBadgeClass(v.tier);
          tier.textContent = v.tier;
          row.appendChild(tier);

          const ruleLink = document.createElement('a');
          ruleLink.className = 'mono wb-rule-link';
          ruleLink.href = `${data.baseUrl}rules/${encodeURIComponent(v.rule_id)}/`;
          ruleLink.textContent = v.rule_id;
          row.appendChild(ruleLink);

          if (typeof v.line === 'number') {
            const lineEl = document.createElement('span');
            lineEl.className = 'mono wb-line';
            lineEl.textContent = `line ${v.line}`;
            row.appendChild(lineEl);
          }

          item.appendChild(row);

          const reason = document.createElement('p');
          reason.className = 'wb-reason';
          reason.textContent = v.reason;
          item.appendChild(reason);

          list.appendChild(item);
        }
        findingsHost.appendChild(list);
      }

      if (run.not_evaluated.length > 0) {
        const ne = document.createElement('p');
        ne.className = 'wb-noteval';
        ne.textContent = `${run.not_evaluated.length} catalog checks skipped without a schema cache (switch to a row-count preset to evaluate them).`;
        findingsHost.appendChild(ne);
      }
    }
  }

  scenarioBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeScenarioId = btn.getAttribute('data-wb-scenario') || activeScenarioId;
      render();
    });
  });
  bindTablistKeyboard(scenarioBtns, (btn) => {
    activeScenarioId = btn.getAttribute('data-wb-scenario') || activeScenarioId;
    render();
  });

  const SOUND_KEY = 'safe-migrate-wb-sound';
  const prefersReducedMotion =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let soundEnabled = !prefersReducedMotion;
  try {
    const savedSound = localStorage.getItem(SOUND_KEY);
    if (savedSound === 'off') soundEnabled = false;
    else if (savedSound === 'on') soundEnabled = true;
  } catch {
    // Ignore storage access errors in private browsing.
  }

  let audioCtx: AudioContext | null = null;

  function syncSoundButton() {
    if (!soundToggleBtn) return;
    soundToggleBtn.setAttribute('aria-pressed', soundEnabled ? 'true' : 'false');
    soundToggleBtn.setAttribute(
      'aria-label',
      soundEnabled ? 'Mute slider click sound' : 'Unmute slider click sound'
    );
  }
  syncSoundButton();

  function playDetentFeedback(stopIndex: number) {
    if (!prefersReducedMotion && typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
      try {
        navigator.vibrate(10);
      } catch {
        // Ignore vibrate restrictions.
      }
    }

    if (!soundEnabled || typeof window === 'undefined') return;
    const AudioCtor =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtor) return;

    try {
      if (!audioCtx) {
        audioCtx = new AudioCtor();
      }
      if (audioCtx.state === 'suspended') {
        audioCtx.resume().catch(() => {});
      }

      const now = audioCtx.currentTime;
      const maxIdx = Math.max(1, data.stops.length - 1);
      const ratio = Math.min(1, Math.max(0, stopIndex / maxIdx));
      const startFreq = 620 - ratio * 260;
      const endFreq = 240 - ratio * 110;

      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(startFreq, now);
      osc.frequency.exponentialRampToValueAtTime(endFreq, now + 0.016);

      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(0.045, now + 0.002);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.018);

      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now);
      osc.stop(now + 0.02);
    } catch {
      // Ignore Web Audio failures on restricted environments.
    }
  }

  soundToggleBtn?.addEventListener('click', () => {
    soundEnabled = !soundEnabled;
    syncSoundButton();
    try {
      localStorage.setItem(SOUND_KEY, soundEnabled ? 'on' : 'off');
    } catch {
      // Ignore storage access errors.
    }
    if (soundEnabled) {
      const idx = Math.max(0, data.stops.findIndex((s) => s.id === activeStopId));
      playDetentFeedback(idx);
    }
  });

  window.addEventListener('pagehide', (event) => {
    if (event.persisted || !audioCtx) return;
    audioCtx.close().catch(() => {});
    audioCtx = null;
  });

  rowSlider?.addEventListener('input', () => {
    const idx = Number(rowSlider.value);
    const stop = data.stops[idx];
    if (stop && stop.id !== activeStopId) {
      activeStopId = stop.id;
      playDetentFeedback(idx);
      render();
    }
  });

  stopBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const nextId = btn.getAttribute('data-wb-stop') || activeStopId;
      if (nextId !== activeStopId) {
        activeStopId = nextId;
        const idx = Math.max(0, data.stops.findIndex((s) => s.id === activeStopId));
        playDetentFeedback(idx);
        render();
      }
    });
  });

  rawToggleBtn?.addEventListener('click', () => {
    showRaw = !showRaw;
    render();
  });

  render();
}

initInstallBar();
initHeroWorkbench();
initCiTabs();
