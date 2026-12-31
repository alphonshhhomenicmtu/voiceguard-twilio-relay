import { describe, expect, it } from 'vitest';
import {
  computeBodySha256Hex,
  computeTwilioSignature,
  extractFirstForwardedHeader,
  parseFormEncodedBody,
  timingSafeEqualStrings,
  verifyTwilioRequestSignature,
} from '../src/server/twilioSignature.js';

describe('Twilio X-Twilio-Signature HMAC-SHA1 validator', () => {
  it('matches the official Twilio SDK reference test vector', () => {
    // Official twilio-node webhooks.spec.js reference vector:
    // URL: https://mycompany.com/myapp.php?foo=1&bar=2
    // AuthToken: 12345
    const url = 'https://mycompany.com/myapp.php?foo=1&bar=2';
    const params = {
      CallSid: 'CA1234567890ABCDE',
      Caller: '+12349013030',
      Digits: '1234',
      From: '+12349013030',
      To: '+18005551212',
    };
    const sig = computeTwilioSignature('12345', url, params);
    expect(sig).toBe('0/KCTR6DLpKmkAf8muzZqo1nDgQ=');
  });

  it('produces identical signatures regardless of POST parameter insertion order', () => {
    const url = 'https://voiceguard.example.com/twiml/voice';
    const sigA = computeTwilioSignature('test_token_abc', url, {
      To: '+15550199999',
      CallSid: 'CA111',
      From: '+15550101234',
    });
    const sigB = computeTwilioSignature('test_token_abc', url, {
      CallSid: 'CA111',
      From: '+15550101234',
      To: '+15550199999',
    });
    expect(sigA).toBe(sigB);
  });

  it('sorts multi-value form parameters deterministically', () => {
    const url = 'https://voiceguard.example.com/twiml/voice';
    const sigA = computeTwilioSignature('tok', url, { Tag: ['b', 'a'] });
    const sigB = computeTwilioSignature('tok', url, { Tag: ['a', 'b'] });
    expect(sigA).toBe(sigB);
  });

  it('verifies valid form-encoded webhook requests', () => {
    const url = 'https://voiceguard.example.com/twiml/voice';
    const rawBody = 'CallSid=CA0099&From=%2B15550101234&To=%2B15550199999';
    const params = parseFormEncodedBody(rawBody);
    const sig = computeTwilioSignature('super_secret_token', url, params);

    const result = verifyTwilioRequestSignature({
      authToken: 'super_secret_token',
      signatureHeader: sig,
      url,
      rawBody,
      contentType: 'application/x-www-form-urlencoded',
    });
    expect(result).toEqual({ valid: true, reason: 'OK' });
  });

  it('rejects tampered form parameters', () => {
    const url = 'https://voiceguard.example.com/twiml/voice';
    const sig = computeTwilioSignature('super_secret_token', url, { CallSid: 'CA0099' });

    const result = verifyTwilioRequestSignature({
      authToken: 'super_secret_token',
      signatureHeader: sig,
      url,
      formParams: { CallSid: 'CA_TAMPERED' },
      contentType: 'application/x-www-form-urlencoded',
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('SIGNATURE_MISMATCH');
  });

  it('verifies JSON webhooks signed with bodySHA256 query parameter', () => {
    const rawBody = JSON.stringify({ event: 'call.ended', callSid: 'CA55' });
    const bodyHash = computeBodySha256Hex(rawBody);
    const url = `https://voiceguard.example.com/webhook?bodySHA256=${bodyHash}`;
    const sig = computeTwilioSignature('json_secret', url);

    const ok = verifyTwilioRequestSignature({
      authToken: 'json_secret',
      signatureHeader: sig,
      url,
      rawBody,
      contentType: 'application/json',
    });
    expect(ok).toEqual({ valid: true, reason: 'OK' });

    const tampered = verifyTwilioRequestSignature({
      authToken: 'json_secret',
      signatureHeader: sig,
      url,
      rawBody: JSON.stringify({ event: 'call.ended', callSid: 'CA_EVIL' }),
      contentType: 'application/json',
    });
    expect(tampered.valid).toBe(false);
    expect(tampered.reason).toBe('BODY_SHA256_MISMATCH');
  });

  it('fails closed when header or auth token is missing', () => {
    const missingHeader = verifyTwilioRequestSignature({
      authToken: 'tok',
      signatureHeader: undefined,
      url: 'https://voiceguard.example.com/twiml/voice',
    });
    expect(missingHeader).toEqual({ valid: false, reason: 'MISSING_SIGNATURE_HEADER' });

    const missingToken = verifyTwilioRequestSignature({
      authToken: '',
      signatureHeader: 'abc',
      url: 'https://voiceguard.example.com/twiml/voice',
    });
    expect(missingToken).toEqual({ valid: false, reason: 'MISSING_AUTH_TOKEN' });
  });

  it('fails closed on invalid request URL', () => {
    const res = verifyTwilioRequestSignature({
      authToken: 'tok',
      signatureHeader: 'abc',
      url: 'not a valid url',
    });
    expect(res).toEqual({ valid: false, reason: 'INVALID_REQUEST_URL' });
  });

  it('verifies wss:// WebSocket upgrade URLs and default port normalization', () => {
    const sig = computeTwilioSignature('ws_secret', 'wss://relay.example.com/ws/conversation-relay');
    const res = verifyTwilioRequestSignature({
      authToken: 'ws_secret',
      signatureHeader: sig,
      url: 'wss://relay.example.com:443/ws/conversation-relay',
    });
    expect(res).toEqual({ valid: true, reason: 'OK' });
  });

  it('timingSafeEqualStrings handles equal, unequal, and differing lengths safely', () => {
    expect(timingSafeEqualStrings('abc123', 'abc123')).toBe(true);
    expect(timingSafeEqualStrings('abc123', 'abc124')).toBe(false);
    expect(timingSafeEqualStrings('short', 'much-longer-string')).toBe(false);
    expect(timingSafeEqualStrings('', 'nonempty')).toBe(false);
  });

  it('normalizes default :443 port for bodySHA256 JSON webhooks and parses multi-hop X-Forwarded headers', () => {
    const rawBody = JSON.stringify({ event: 'status', callSid: 'CA_JSON_443' });
    const bodyHash = computeBodySha256Hex(rawBody);
    const sigNoPort = computeTwilioSignature(
      'json_secret',
      `https://relay.example.com/webhook?bodySHA256=${bodyHash}`,
    );
    const res = verifyTwilioRequestSignature({
      authToken: 'json_secret',
      signatureHeader: sigNoPort,
      url: `https://relay.example.com:443/webhook?bodySHA256=${bodyHash}`,
      rawBody,
      contentType: 'application/json',
    });
    expect(res).toEqual({ valid: true, reason: 'OK' });

    expect(extractFirstForwardedHeader('https, http')).toBe('https');
    expect(extractFirstForwardedHeader(['relay.run.app, proxy.internal', 'ignored'])).toBe('relay.run.app');
    expect(extractFirstForwardedHeader('  https\r\n, http ')).toBe('https');
    expect(extractFirstForwardedHeader(undefined)).toBeUndefined();
  });
});
