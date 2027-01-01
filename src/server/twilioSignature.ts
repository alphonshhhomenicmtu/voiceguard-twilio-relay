import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export type TwilioFormParams = Readonly<Record<string, string | readonly string[]>>;

export interface VerifyTwilioSignatureInput {
  readonly authToken: string;
  readonly signatureHeader: string | string[] | undefined;
  readonly url: string;
  readonly formParams?: TwilioFormParams;
  readonly rawBody?: string;
  readonly contentType?: string;
}

export interface VerifyTwilioSignatureResult {
  readonly valid: boolean;
  readonly reason: string;
}

/**
 * Constant-time UTF-8 string comparison using crypto.timingSafeEqual.
 */
export function timingSafeEqualStrings(expected: string, actual: string): boolean {
  const bufA = Buffer.from(expected, 'utf8');
  const bufB = Buffer.from(actual, 'utf8');
  if (bufA.length !== bufB.length) {
    // Perform a dummy constant-time compare against itself before returning false
    // to avoid branch timing bias on empty/short tokens.
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Compute the official Twilio X-Twilio-Signature (HMAC-SHA1 Base64) for a URL
 * and optional POST application/x-www-form-urlencoded parameters.
 *
 * Per Twilio Security Spec:
 * 1. Start with the full request URL including protocol, host, path, and query string.
 * 2. If form parameters are present, sort parameter names lexicographically.
 * 3. Append each key followed immediately by its value (multi-value keys sorted ascending).
 * 4. Compute HMAC-SHA1 with the Twilio Auth Token and Base64-encode the digest.
 */
export function computeTwilioSignature(
  authToken: string,
  url: string,
  formParams?: TwilioFormParams,
): string {
  if (!authToken) {
    throw new RangeError('authToken must be a non-empty string');
  }
  if (!url) {
    throw new RangeError('url must be a non-empty string');
  }

  let data = url;
  if (formParams) {
    const keys = Object.keys(formParams).sort();
    for (const key of keys) {
      const value = formParams[key];
      if (Array.isArray(value)) {
        const sortedVals = [...value].sort();
        for (const item of sortedVals) {
          data += key + String(item);
        }
      } else if (value !== undefined) {
        data += key + String(value);
      }
    }
  }

  return createHmac('sha1', authToken).update(data, 'utf8').digest('base64');
}

/**
 * Compute lowercase hex SHA-256 of a raw webhook body (used with Twilio bodySHA256 query parameter).
 */
export function computeBodySha256Hex(rawBody: string): string {
  return createHash('sha256').update(rawBody, 'utf8').digest('hex');
}

/**
 * Parse application/x-www-form-urlencoded payload into string or string[] values.
 */
export function parseFormEncodedBody(rawBody: string): Record<string, string | string[]> {
  const params = new URLSearchParams(rawBody);
  const out: Record<string, string | string[]> = {};
  for (const [key, value] of params.entries()) {
    const existing = out[key];
    if (existing === undefined) {
      out[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      out[key] = [existing, value];
    }
  }
  return out;
}

/**
 * Extract the leftmost non-empty token from an X-Forwarded-* header, handling both
 * string[] multi-headers and comma-separated multi-proxy chains (e.g. "https, http"),
 * while stripping any CR/LF characters.
 */
export function extractFirstForwardedHeader(
  header: string | string[] | undefined,
): string | undefined {
  const raw = Array.isArray(header) ? header[0] : header;
  if (typeof raw !== 'string') {
    return undefined;
  }
  const first = raw.split(',')[0]?.replace(/[\r\n]/g, '').trim();
  return first && first.length > 0 ? first : undefined;
}

function matchesSignatureAcrossUrlVariants(
  authToken: string,
  rawUrl: string,
  parsedUrl: URL,
  signatureHeader: string,
  paramsToSign?: TwilioFormParams,
): boolean {
  const expectedSig = computeTwilioSignature(authToken, rawUrl, paramsToSign);
  if (timingSafeEqualStrings(expectedSig, signatureHeader)) {
    return true;
  }

  // Twilio may normalize or include default ports (:443/:80) when signing proxied URLs.
  // Note: WHATWG URL automatically strips default ports in parsedUrl.toString().
  const normalizedUrl = parsedUrl.toString();
  if (normalizedUrl !== rawUrl) {
    const altSig = computeTwilioSignature(authToken, normalizedUrl, paramsToSign);
    if (timingSafeEqualStrings(altSig, signatureHeader)) {
      return true;
    }
  }

  // Also test explicit default port variant if input omitted it (mirrors Twilio official SDK)
  if (!parsedUrl.port) {
    const defaultPort =
      parsedUrl.protocol === 'https:' || parsedUrl.protocol === 'wss:'
        ? '443'
        : parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'ws:'
          ? '80'
          : '';
    if (defaultPort) {
      const explicitPortUrl = `${parsedUrl.protocol}//${parsedUrl.hostname}:${defaultPort}${parsedUrl.pathname}${parsedUrl.search}`;
      const portSig = computeTwilioSignature(authToken, explicitPortUrl, paramsToSign);
      if (timingSafeEqualStrings(portSig, signatureHeader)) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Verify an inbound Twilio webhook or WebSocket upgrade request using strict
 * timing-safe HMAC-SHA1 comparison. Fails closed on missing token, missing header,
 * bodySHA256 mismatch, or signature mismatch.
 */
export function verifyTwilioRequestSignature(
  input: VerifyTwilioSignatureInput,
): VerifyTwilioSignatureResult {
  if (!input.authToken || input.authToken.trim().length === 0) {
    return { valid: false, reason: 'MISSING_AUTH_TOKEN' };
  }

  if (Array.isArray(input.signatureHeader)) {
    if (input.signatureHeader.length === 0) {
      return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
    }
    if (input.signatureHeader.length > 1) {
      return { valid: false, reason: 'DUPLICATE_SIGNATURE_HEADER' };
    }
  }

  const header = Array.isArray(input.signatureHeader)
    ? input.signatureHeader[0]
    : input.signatureHeader;
  if (!header || header.trim().length === 0) {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.url);
  } catch {
    return { valid: false, reason: 'INVALID_REQUEST_URL' };
  }

  const cleanSig = header.trim();
  const bodyShaParams = parsedUrl.searchParams.getAll('bodySHA256');
  if (bodyShaParams.length > 1) {
    return { valid: false, reason: 'DUPLICATE_BODY_SHA256_PARAM' };
  }
  const bodyShaParam = bodyShaParams.length === 1 ? bodyShaParams[0] : null;
  const isFormUrlEncoded =
    input.contentType?.toLowerCase().includes('application/x-www-form-urlencoded') ??
    (input.formParams !== undefined && bodyShaParam === null);

  if (bodyShaParam !== null) {
    const computedBodyHash = computeBodySha256Hex(input.rawBody ?? '');
    if (!timingSafeEqualStrings(computedBodyHash, bodyShaParam.toLowerCase())) {
      return { valid: false, reason: 'BODY_SHA256_MISMATCH' };
    }
    return matchesSignatureAcrossUrlVariants(input.authToken, input.url, parsedUrl, cleanSig)
      ? { valid: true, reason: 'OK' }
      : { valid: false, reason: 'SIGNATURE_MISMATCH' };
  }

  const paramsToSign = isFormUrlEncoded
    ? input.formParams ?? (input.rawBody ? parseFormEncodedBody(input.rawBody) : undefined)
    : undefined;

  return matchesSignatureAcrossUrlVariants(
    input.authToken,
    input.url,
    parsedUrl,
    cleanSig,
    paramsToSign,
  )
    ? { valid: true, reason: 'OK' }
    : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}
