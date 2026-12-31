#!/usr/bin/env node
/**
 * Unit tests for `#v1:` share URL codec (roundtrip, 8 KB compressed cap,
 * 256 KB streaming zip-bomb cap, invalid input rejection).
 */
import assert from 'node:assert/strict';
import zlib from 'node:zlib';

const MAX_COMPRESSED_BYTES = 8 * 1024;
const MAX_DECOMPRESSED_BYTES = 256 * 1024;
const SHARE_PREFIX = '#v1:';

function toBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function fromBase64Url(encoded) {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error('Invalid base64url');
  }
  return new Uint8Array(Buffer.from(encoded, 'base64url'));
}

function supportsWebDeflateRaw() {
  try {
    new DecompressionStream('deflate-raw');
    return true;
  } catch {
    return false;
  }
}

async function inflateRawBounded(compressed, maxBytes = MAX_DECOMPRESSED_BYTES) {
  if (compressed.byteLength > MAX_COMPRESSED_BYTES) {
    throw new Error('compressed limit exceeded');
  }
  if (supportsWebDeflateRaw()) {
    const stream = new DecompressionStream('deflate-raw');
    const writer = stream.writable.getWriter();
    const writePromise = writer.write(compressed).then(() => writer.close()).catch(() => {});
    const reader = stream.readable.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel('decompressed size limit exceeded');
          throw new Error('decompressed limit exceeded');
        }
        chunks.push(value);
      }
    } finally {
      await writePromise;
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c)));
  }

  // Node 18 fallback: streaming inflateRaw with identical byte-cap cancellation.
  return new Promise((resolve, reject) => {
    const inflater = zlib.createInflateRaw();
    const chunks = [];
    let total = 0;
    let settled = false;

    inflater.on('data', (chunk) => {
      total += chunk.byteLength;
      if (total > maxBytes) {
        settled = true;
        inflater.destroy();
        reject(new Error('decompressed limit exceeded'));
        return;
      }
      chunks.push(chunk);
    });
    inflater.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    inflater.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
    inflater.end(Buffer.from(compressed));
  });
}

let passed = 0;

// 1. Roundtrip valid payload
{
  const payload = {
    sql: 'CREATE INDEX idx ON public.orders (user_id);',
    preset: 'demo_10m',
    pg_version: 16,
    config_toml: 'tier1_threshold_rows = 50000',
  };
  const compressed = zlib.deflateRawSync(Buffer.from(JSON.stringify(payload)));
  const hash = SHARE_PREFIX + toBase64Url(compressed);
  const restored = JSON.parse(
    (await inflateRawBounded(fromBase64Url(hash.slice(SHARE_PREFIX.length)))).toString('utf8')
  );
  assert.deepEqual(restored, payload);
  passed += 1;
}

// 2. Reject >8 KB compressed input
{
  const oversized = new Uint8Array(MAX_COMPRESSED_BYTES + 1);
  await assert.rejects(() => inflateRawBounded(oversized), /compressed limit exceeded/);
  passed += 1;
}

// 3. Reject zip bomb (tiny compressed payload expanding to >256 KB)
{
  const bombPlain = Buffer.alloc(512 * 1024, 0x41);
  const bombCompressed = zlib.deflateRawSync(bombPlain);
  assert.ok(bombCompressed.byteLength < 1024, 'zip bomb should compress under 1 KB');
  await assert.rejects(
    () => inflateRawBounded(new Uint8Array(bombCompressed)),
    /decompressed limit exceeded/
  );
  passed += 1;
}

// 4. Reject invalid base64url characters
{
  assert.throws(() => fromBase64Url('not!valid+base64='), /Invalid base64url/);
  passed += 1;
}

console.log(`check-share.mjs: ${passed}/${passed} assertions passed`);
