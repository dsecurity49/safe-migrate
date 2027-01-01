/**
 * Hardened `#v1:` share URL codec for the safe-migrate Playground.
 *
 * Uses `CompressionStream('deflate-raw')` + base64url with:
 * - Hard 8 KB compressed input cap (prevents oversized URLs / CPU abuse)
 * - Streaming `ReadableStream` decompression capped at 256 KB decompressed output
 *   (calls `reader.cancel()` immediately on overflow to block zip-bomb OOM DoS)
 */

export const SHARE_PREFIX = '#v1:';
export const MAX_COMPRESSED_BYTES = 8 * 1024;
export const MAX_DECOMPRESSED_BYTES = 256 * 1024;

export interface SharePayload {
  sql: string;
  preset: string;
  pg_version: number;
  config_toml?: string;
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(encoded: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error('Invalid base64url characters in share payload.');
  }
  const padded = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function deflateRawBytes(input: Uint8Array): Promise<Uint8Array> {
  if (typeof CompressionStream === 'undefined') {
    throw new Error('CompressionStream is not available in this browser.');
  }
  const stream = new CompressionStream('deflate-raw');
  const writer = stream.writable.getWriter();
  const writePromise = writer.write(input as BufferSource).then(() => writer.close());
  writePromise.catch(() => {
    // Prevent unhandled rejection if draining the readable side throws first.
  });

  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  await writePromise;

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function inflateRawBounded(
  compressed: Uint8Array,
  maxBytes = MAX_DECOMPRESSED_BYTES
): Promise<Uint8Array> {
  if (compressed.byteLength > MAX_COMPRESSED_BYTES) {
    throw new Error(`Share payload exceeds ${MAX_COMPRESSED_BYTES} bytes compressed limit.`);
  }
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream is not available in this browser.');
  }

  const stream = new DecompressionStream('deflate-raw');
  const writer = stream.writable.getWriter();
  const writePromise = writer
    .write(compressed as BufferSource)
    .then(() => writer.close())
    .catch(() => {
      // Ignore write-side abort when reader cancels on size overflow.
    });

  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('decompressed size limit exceeded');
        throw new Error(`Share payload exceeds ${maxBytes} bytes decompressed limit.`);
      }
      chunks.push(value);
    }
  } finally {
    await writePromise;
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function encodeShareHash(payload: SharePayload): Promise<string> {
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
  if (jsonBytes.byteLength > MAX_DECOMPRESSED_BYTES) {
    throw new Error('Migration input is too large to encode in a share URL.');
  }
  const compressed = await deflateRawBytes(jsonBytes);
  if (compressed.byteLength > MAX_COMPRESSED_BYTES) {
    throw new Error('Compressed share URL exceeds the 8 KB limit.');
  }
  return `${SHARE_PREFIX}${toBase64Url(compressed)}`;
}

export async function decodeShareHash(hash: string): Promise<SharePayload | null> {
  if (!hash || !hash.startsWith(SHARE_PREFIX)) {
    return null;
  }
  const encoded = hash.slice(SHARE_PREFIX.length);
  if (!encoded) {
    throw new Error('Empty share payload.');
  }
  // Quick upper-bound check on base64url length before decoding.
  if (encoded.length > Math.ceil((MAX_COMPRESSED_BYTES * 4) / 3) + 4) {
    throw new Error('Share URL exceeds the 8 KB compressed limit.');
  }
  const compressed = fromBase64Url(encoded);
  const decompressed = await inflateRawBounded(compressed, MAX_DECOMPRESSED_BYTES);
  const raw = JSON.parse(new TextDecoder().decode(decompressed)) as Partial<SharePayload>;

  if (typeof raw.sql !== 'string') {
    throw new Error('Share payload is missing sql.');
  }
  const preset = typeof raw.preset === 'string' && raw.preset.trim() ? raw.preset : 'demo_10m';
  const pgVersion =
    typeof raw.pg_version === 'number' && Number.isInteger(raw.pg_version) && raw.pg_version >= 14 && raw.pg_version <= 19
      ? raw.pg_version
      : 16;
  const configToml = typeof raw.config_toml === 'string' ? raw.config_toml : undefined;

  return {
    sql: raw.sql,
    preset,
    pg_version: pgVersion,
    config_toml: configToml,
  };
}
