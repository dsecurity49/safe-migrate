/// <reference lib="webworker" />

interface WasmModule {
  default: () => Promise<unknown>;
  version: () => string;
  list_presets: () => string;
  inspect_preset: (presetId: string) => string;
  analyze_sql: (requestJson: string) => string;
}

type WorkerInMessage =
  | { type: 'init'; baseUrl: string }
  | {
      type: 'analyze';
      id: number;
      request: {
        sql: string;
        filename: string;
        preset: string;
        pg_version?: number;
        config_toml?: string;
      };
    }
  | { type: 'inspect'; id: number; preset: string };

let wasmMod: WasmModule | null = null;

async function resolveWasmEntryUrl(baseUrl: string): Promise<string> {
  const normalized = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
  const manifestUrl = new URL(`${normalized}wasm/manifest.json`, self.location.origin).toString();
  try {
    const res = await fetch(manifestUrl, { cache: 'no-cache' });
    if (res.ok) {
      const data = (await res.json()) as { js?: string };
      const jsPath = typeof data.js === 'string' ? data.js.trim() : '';
      if (
        jsPath &&
        /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*\.js$/.test(jsPath) &&
        !jsPath.split('/').includes('..')
      ) {
        return new URL(`${normalized}wasm/${jsPath}`, self.location.origin).toString();
      }
    }
  } catch {
    // Fall back to unhashed path for local development.
  }
  return new URL(`${normalized}wasm/safe_migrate_wasm.js`, self.location.origin).toString();
}

self.addEventListener('message', async (event: MessageEvent<WorkerInMessage>) => {
  const msg = event.data;

  if (msg.type === 'init') {
    try {
      const entryUrl = await resolveWasmEntryUrl(msg.baseUrl);
      const mod = (await import(/* @vite-ignore */ entryUrl)) as WasmModule;
      await mod.default();
      wasmMod = mod;
      const version = mod.version();
      const presets = JSON.parse(mod.list_presets());
      self.postMessage({ type: 'ready', version, presets });
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : 'Failed to load WebAssembly analyzer.';
      self.postMessage({
        type: 'init-error',
        message: `WASM analyzer unavailable (${message}). Run the wasm-bindgen build or try the CLI locally.`,
      });
    }
    return;
  }

  if (!wasmMod) {
    self.postMessage({
      type: 'error',
      id: msg.id,
      message: 'Analyzer is still initializing.',
    });
    return;
  }

  if (msg.type === 'analyze') {
    try {
      const started = performance.now();
      const raw = wasmMod.analyze_sql(JSON.stringify(msg.request));
      const elapsedMs = Math.max(0.1, performance.now() - started);
      const response = JSON.parse(raw);
      self.postMessage({ type: 'result', id: msg.id, response, elapsedMs });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      self.postMessage({ type: 'error', id: msg.id, message });
    }
    return;
  }

  if (msg.type === 'inspect') {
    try {
      const raw = wasmMod.inspect_preset(msg.preset);
      const inspection = JSON.parse(raw);
      self.postMessage({ type: 'inspect-result', id: msg.id, inspection });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      self.postMessage({ type: 'error', id: msg.id, message });
    }
  }
});
