#!/usr/bin/env node
/**
 * Unit tests for the production `#v1:` share URL codec (`site/src/lib/share-url.ts`):
 * roundtrip (including larger payload deadlock guard), 8 KB compressed cap,
 * 256 KB streaming zip-bomb cap, and invalid base64url rejection.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { transformSync } from 'esbuild';

function ensureDeflateRawStreams() {
  try {
    new CompressionStream('deflate-raw');
    new DecompressionStream('deflate-raw');
    return;
  } catch {
    // Node 18 lacks `'deflate-raw'` in native CompressionStream; shim it with node:zlib
    // so tests still exercise the exact production `share-url.ts` stream logic.
  }

  function makeZlibTransformStream(createStream) {
    const z = createStream();
    let controllerRef;
    let settled = false;
    let doneResolve;
    let doneReject;
    const done = new Promise((resolve, reject) => {
      doneResolve = resolve;
      doneReject = reject;
    });

    z.on('data', (chunk) => {
      if (controllerRef) controllerRef.enqueue(new Uint8Array(chunk));
    });
    z.on('end', () => {
      if (!settled) {
        settled = true;
        doneResolve();
      }
    });
    z.on('error', (err) => {
      if (!settled) {
        settled = true;
        doneReject(err);
      }
    });
    z.on('close', () => {
      if (!settled) {
        settled = true;
        doneResolve();
      }
    });

    const readable = new ReadableStream({
      start(controller) {
        controllerRef = controller;
        done.then(
          () => {
            try {
              controller.close();
            } catch {
              // Already cancelled/closed.
            }
          },
          (err) => {
            try {
              controller.error(err);
            } catch {
              // Already cancelled/closed.
            }
          }
        );
      },
      cancel() {
        z.destroy();
      },
    });

    const writable = new WritableStream({
      write(chunk) {
        return new Promise((resolve, reject) => {
          if (z.destroyed) {
            reject(new Error('stream aborted'));
            return;
          }
          z.write(Buffer.from(chunk), (err) => (err ? reject(err) : resolve()));
        });
      },
      close() {
        z.end();
        return done;
      },
      abort() {
        z.destroy();
      },
    });

    return { readable, writable };
  }

  globalThis.CompressionStream = class CompressionStreamShim {
    constructor(format) {
      if (format !== 'deflate-raw') throw new Error(`Unsupported format: ${format}`);
      Object.assign(this, makeZlibTransformStream(() => zlib.createDeflateRaw()));
    }
  };
  globalThis.DecompressionStream = class DecompressionStreamShim {
    constructor(format) {
      if (format !== 'deflate-raw') throw new Error(`Unsupported format: ${format}`);
      Object.assign(this, makeZlibTransformStream(() => zlib.createInflateRaw()));
    }
  };
}

ensureDeflateRawStreams();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const shareTs = fs.readFileSync(path.resolve(__dirname, '../src/lib/share-url.ts'), 'utf8');
const { code } = transformSync(shareTs, { loader: 'ts', format: 'esm' });
const {
  MAX_COMPRESSED_BYTES,
  SHARE_PREFIX,
  decodeShareHash,
  deflateRawBytes,
  encodeShareHash,
  fromBase64Url,
  inflateRawBounded,
  toBase64Url,
} = await import(
  `data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`
);

async function withTimeout(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

let passed = 0;

// 1. Roundtrip valid payload through production encodeShareHash / decodeShareHash
{
  const payload = {
    sql: 'CREATE INDEX idx ON public.orders (user_id);',
    preset: 'demo_10m',
    pg_version: 16,
    config_toml: 'tier1_threshold_rows = 50000',
  };
  const hash = await withTimeout(encodeShareHash(payload), 3000, 'encodeShareHash');
  assert.ok(hash.startsWith(SHARE_PREFIX));
  const restored = await withTimeout(decodeShareHash(hash), 3000, 'decodeShareHash');
  assert.deepEqual(restored, payload);
  passed += 1;
}

// 2. Roundtrip larger (>64 KB) SQL payload with timeout to catch CompressionStream backpressure deadlocks
{
  const largeSql = '-- padding comment line for stream backpressure test\nSELECT 1;\n'.repeat(1200);
  assert.ok(Buffer.byteLength(largeSql, 'utf8') > 64 * 1024);
  const payload = {
    sql: largeSql,
    preset: 'demo_1m',
    pg_version: 17,
    config_toml: undefined,
  };
  const hash = await withTimeout(encodeShareHash(payload), 3000, 'large encodeShareHash');
  const restored = await withTimeout(decodeShareHash(hash), 3000, 'large decodeShareHash');
  assert.deepEqual(restored, payload);
  passed += 1;
}

// 3. Reject >8 KB compressed input
{
  const oversized = new Uint8Array(MAX_COMPRESSED_BYTES + 1);
  await assert.rejects(() => inflateRawBounded(oversized), /compressed limit/);
  passed += 1;
}

// 4. Reject zip bomb (tiny compressed payload expanding to >256 KB)
{
  const bombPlain = Buffer.alloc(512 * 1024, 0x41);
  const bombCompressed = zlib.deflateRawSync(bombPlain);
  assert.ok(bombCompressed.byteLength < 1024, 'zip bomb should compress under 1 KB');
  const bombHash = `${SHARE_PREFIX}${toBase64Url(new Uint8Array(bombCompressed))}`;
  await assert.rejects(
    () => withTimeout(decodeShareHash(bombHash), 3000, 'zip bomb decode'),
    /decompressed limit/
  );
  passed += 1;
}

// 5. Reject invalid base64url characters
{
  assert.throws(() => fromBase64Url('not!valid+base64='), /Invalid base64url/);
  passed += 1;
}

// 6. Enforce backpressure safety: deflateRawBytes must start reading before writer.write() resolves
{
  const OrigCompressionStream = globalThis.CompressionStream;
  globalThis.CompressionStream = class BackpressuredStream {
    constructor() {
      let releaseWrite;
      const writeBlocked = new Promise((resolve) => {
        releaseWrite = resolve;
      });
      let emitted = false;
      this.writable = new WritableStream({
        write() {
          return writeBlocked;
        },
      });
      this.readable = new ReadableStream(
        {
          pull(controller) {
            if (!emitted) {
              emitted = true;
              releaseWrite();
              controller.enqueue(new Uint8Array([1, 2, 3]));
            } else {
              controller.close();
            }
          },
        },
        { highWaterMark: 0 }
      );
    }
  };
  try {
    const out = await withTimeout(
      deflateRawBytes(new Uint8Array([9, 8, 7])),
      1000,
      'backpressured deflateRawBytes'
    );
    assert.deepEqual(Array.from(out), [1, 2, 3]);
    passed += 1;
  } finally {
    globalThis.CompressionStream = OrigCompressionStream;
  }
}

// 7. Non-integer pg_version falls back to 16
{
  const rawJson = JSON.stringify({ sql: 'SELECT 1;', preset: 'demo_10m', pg_version: 16.5 });
  const compressed = await deflateRawBytes(new TextEncoder().encode(rawJson));
  const b64 = Buffer.from(compressed)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const decoded = await decodeShareHash(`#v1:${b64}`);
  assert.equal(decoded?.pg_version, 16);
  passed += 1;
}

console.log(`check-share.mjs: ${passed}/${passed} assertions passed`);
