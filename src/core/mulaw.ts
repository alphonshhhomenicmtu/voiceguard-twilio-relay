/**
 * ITU-T G.711 mu-law codec (Twilio Media Streams 8kHz mono) and strict RFC 4648 base64 utilities.
 */

const MULAW_BIAS = 0x84;
const MULAW_CLIP = 32635;

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i++) {
  BASE64_LOOKUP[BASE64_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Decode ITU-T G.711 mu-law bytes into signed 16-bit PCM samples.
 */
export function decodeMulawToPcm16(mulawBytes: Uint8Array): Int16Array {
  const out = new Int16Array(mulawBytes.length);
  for (let i = 0; i < mulawBytes.length; i++) {
    const u = (~mulawBytes[i]) & 0xff;
    const sign = u & 0x80;
    const exponent = (u >> 4) & 0x07;
    const mantissa = u & 0x0f;
    let magnitude = ((mantissa << 3) + MULAW_BIAS) << exponent;
    magnitude -= MULAW_BIAS;
    out[i] = sign ? -magnitude : magnitude;
  }
  return out;
}

/**
 * Encode signed 16-bit PCM samples into ITU-T G.711 mu-law bytes.
 */
export function encodePcm16ToMulaw(pcmSamples: ArrayLike<number>): Uint8Array {
  const out = new Uint8Array(pcmSamples.length);
  for (let i = 0; i < pcmSamples.length; i++) {
    const sample = Math.max(-32768, Math.min(32767, Math.trunc(pcmSamples[i])));
    const sign = sample < 0 ? 0x80 : 0x00;
    let magnitude = sample < 0 ? -sample : sample;
    if (magnitude > MULAW_CLIP) {
      magnitude = MULAW_CLIP;
    }
    magnitude += MULAW_BIAS;

    let exponent = 7;
    let expMask = 0x4000;
    while (exponent > 0 && (magnitude & expMask) === 0) {
      exponent--;
      expMask >>= 1;
    }

    const mantissa = (magnitude >> (exponent + 3)) & 0x0f;
    out[i] = ~(sign | (exponent << 4) | mantissa) & 0xff;
  }
  return out;
}

/**
 * Compute normalized RMS energy in [0.0, 1.0] for a 16-bit PCM frame.
 */
export function computeFrameRms(pcmSamples: ArrayLike<number>): number {
  if (pcmSamples.length === 0) {
    return 0;
  }
  let totalSq = 0;
  for (let i = 0; i < pcmSamples.length; i++) {
    const norm = Math.max(-1, Math.min(1, pcmSamples[i] / 32768));
    totalSq += norm * norm;
  }
  const rms = Math.sqrt(totalSq / pcmSamples.length);
  return Math.min(1, rms);
}

/**
 * Encode raw bytes to RFC 4648 standard base64 string (isomorphic Node & Browser).
 */
export function encodeBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1] : 0;
    const b2 = hasB2 ? bytes[i + 2] : 0;

    const triplet = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_ALPHABET[(triplet >> 18) & 0x3f];
    out += BASE64_ALPHABET[(triplet >> 12) & 0x3f];
    out += hasB1 ? BASE64_ALPHABET[(triplet >> 6) & 0x3f] : '=';
    out += hasB2 ? BASE64_ALPHABET[triplet & 0x3f] : '=';
  }
  return out;
}

/**
 * Strictly decode standard RFC 4648 base64. Throws on invalid alphabet,
 * bad padding, or non-multiple-of-4 length.
 */
export function decodeBase64Strict(input: string): Uint8Array {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Base64 payload must be a non-empty string');
  }
  if (input.length % 4 !== 0) {
    throw new Error('Base64 payload length must be a multiple of 4');
  }

  let padding = 0;
  if (input.endsWith('==')) {
    padding = 2;
  } else if (input.endsWith('=')) {
    padding = 1;
  }

  const outLen = (input.length / 4) * 3 - padding;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < input.length; i += 4) {
    const c0 = input.charCodeAt(i);
    const c1 = input.charCodeAt(i + 1);
    const c2 = input.charCodeAt(i + 2);
    const c3 = input.charCodeAt(i + 3);

    const isLast = i + 4 === input.length;
    const v0 = c0 < 128 ? BASE64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? BASE64_LOOKUP[c1] : -1;
    const pad2 = isLast && c2 === 61 && c3 === 61;
    const pad3 = isLast && c3 === 61;
    const v2 = pad2 ? 0 : c2 < 128 ? BASE64_LOOKUP[c2] : -1;
    const v3 = pad3 ? 0 : c3 < 128 ? BASE64_LOOKUP[c3] : -1;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error('Base64 payload contains illegal characters or misplaced padding');
    }

    const triplet = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (triplet >> 16) & 0xff;
    if (!pad2) {
      out[outIdx++] = (triplet >> 8) & 0xff;
    }
    if (!pad3) {
      out[outIdx++] = triplet & 0xff;
    }
  }

  return out;
}

/**
 * Synthesize a deterministic 20ms G.711 mu-law sine-wave audio frame encoded in base64.
 */
export function synthesizeMulawFrameB64(
  amplitude: number,
  options: { freqHz?: number; sampleRateHz?: number; durationMs?: number } = {},
): string {
  const freqHz = options.freqHz ?? 440;
  const sampleRateHz = options.sampleRateHz ?? 8000;
  const durationMs = options.durationMs ?? 20;
  const nSamples = Math.max(1, Math.round((sampleRateHz * durationMs) / 1000));
  const pcm = new Int16Array(nSamples);
  for (let i = 0; i < nSamples; i++) {
    pcm[i] = Math.trunc(amplitude * Math.sin((2 * Math.PI * freqHz * i) / sampleRateHz));
  }
  return encodeBase64(encodePcm16ToMulaw(pcm));
}
