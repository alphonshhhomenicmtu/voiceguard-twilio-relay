/**
 * Deterministic FIPS 180-4 SHA-256 and canonical JSON serialization.
 * Zero Node-only dependencies so hashes match identically in server and browser runtimes.
 */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const textEncoder = new TextEncoder();

function rotr(value: number, shift: number): number {
  return (value >>> shift) | (value << (32 - shift));
}

/**
 * Compute lowercase hexadecimal SHA-256 digest of a UTF-8 string or raw byte array.
 */
export function sha256Hex(input: string | Uint8Array): string {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  const bitLenHi = Math.floor((bytes.length * 8) / 0x100000000);
  const bitLenLo = (bytes.length * 8) >>> 0;

  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, '0'))
    .join('');
}

const MAX_SERIALIZE_DEPTH = 32;

function serializeCanonical(value: unknown, path: string, seen: Set<object>, depth: number): string {
  if (depth > MAX_SERIALIZE_DEPTH) {
    throw new Error(`Payload exceeds maximum nesting depth at ${path}`);
  }
  if (value === null) {
    return 'null';
  }
  const kind = typeof value;
  if (kind === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (kind === 'string') {
    return JSON.stringify(value);
  }
  if (kind === 'number') {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new Error(`Non-finite number at ${path}: ${String(num)}`);
    }
    return Object.is(num, -0) ? '0' : JSON.stringify(num);
  }
  if (kind === 'undefined') {
    throw new Error(`Unsupported undefined value at ${path}`);
  }
  if (kind !== 'object') {
    throw new Error(`Unsupported value type ${kind} at ${path}`);
  }

  const obj = value as object;
  if (seen.has(obj)) {
    throw new Error(`Circular reference detected at ${path}`);
  }
  seen.add(obj);

  try {
    if (Array.isArray(obj)) {
      const items = obj.map((item, idx) =>
        serializeCanonical(item, `${path}[${idx}]`, seen, depth + 1),
      );
      return `[${items.join(',')}]`;
    }

    const proto = Object.getPrototypeOf(obj);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error(`Non-plain object at ${path}`);
    }

    const record = obj as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const propVal = record[key];
      if (propVal === undefined) {
        continue;
      }
      parts.push(`${JSON.stringify(key)}:${serializeCanonical(propVal, `${path}.${key}`, seen, depth + 1)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    seen.delete(obj);
  }
}

/**
 * Deterministically serialize a JSON-compatible value with recursively sorted keys
 * and strict finite-number checks.
 */
export function canonicalJsonString(payload: unknown): string {
  return serializeCanonical(payload, 'root', new Set<object>(), 0);
}

/**
 * Deterministically serialize a payload to canonical UTF-8 JSON bytes.
 */
export function canonicalJsonBytes(payload: unknown): Uint8Array {
  return textEncoder.encode(canonicalJsonString(payload));
}

/**
 * Compute byte length of a canonical JSON payload.
 */
export function canonicalPayloadByteLength(payload: unknown): number {
  return canonicalJsonBytes(payload).byteLength;
}
