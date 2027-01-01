import http from 'node:http';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import {
  buildConversationRelayTwiml,
  buildMediaStreamTwiml,
  escapeXmlAttr,
} from '../src/core/protocol.js';
import type { VoiceLlmProvider } from '../src/core/llmAdapter.js';
import { createVoiceGuardServer } from '../src/server/app.js';
import {
  computeBodySha256Hex,
  computeTwilioSignature,
  verifyTwilioRequestSignature,
} from '../src/server/twilioSignature.js';

describe('Protocol, auth, and barge-in edge-case regressions', () => {
  it('strips XML 1.0 illegal control characters and escapes CR/LF/TAB in TwiML attributes', () => {
    const dirty = 'hi\x00\x08\x0b\x0c\x1f\ufffe\uffff\r\n\t"<&>\'';
    const escaped = escapeXmlAttr(dirty);
    expect(/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/.test(escaped)).toBe(false);
    expect(escaped).toBe('hi&#xD;&#xA;&#x9;&quot;&lt;&amp;&gt;&apos;');

    const crXml = buildConversationRelayTwiml({
      websocketUrl: 'wss://example.com/ws/conversation-relay',
      welcomeGreeting: 'Welcome\x00\x0bcaller',
      parameters: { callSid: 'CA_TEST\x08_1', note: 'line1\nline2' },
    });
    expect(/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/.test(crXml)).toBe(false);
    expect(crXml).toContain('welcomeGreeting="Welcomecaller"');
    expect(crXml).toContain('value="CA_TEST_1"');
    expect(crXml).toContain('value="line1&#xA;line2"');

    const msXml = buildMediaStreamTwiml({
      websocketUrl: 'wss://example.com/ws/media-stream',
      parameters: { callSid: 'CA_MEDIA\x00_1' },
    });
    expect(/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/.test(msXml)).toBe(false);
    expect(msXml).toContain('value="CA_MEDIA_1"');
  });

  it('rejects duplicate bodySHA256 query parameters in Twilio webhook signature verification', () => {
    const body = JSON.stringify({ call: 'ok' });
    const validHash = computeBodySha256Hex(body);
    const token = 'secret-twilio-token-12345';
    const dupUrl = `https://example.com/twiml/voice?bodySHA256=${validHash}&bodySHA256=deadbeef`;
    const sig = computeTwilioSignature(token, dupUrl);

    const res = verifyTwilioRequestSignature({
      authToken: token,
      signatureHeader: sig,
      url: dupUrl,
      rawBody: body,
      contentType: 'application/json',
    });
    expect(res.valid).toBe(false);
    expect(res.reason).toBe('DUPLICATE_BODY_SHA256_PARAM');

    // Valid single bodySHA256 still passes cleanly.
    const singleUrl = `https://example.com/twiml/voice?bodySHA256=${validHash}`;
    const singleRes = verifyTwilioRequestSignature({
      authToken: token,
      signatureHeader: computeTwilioSignature(token, singleUrl),
      url: singleUrl,
      rawBody: body,
      contentType: 'application/json',
    });
    expect(singleRes).toEqual({ valid: true, reason: 'OK' });
  });

  it('rejects comma-stuffed and duplicate audit API auth headers fail-closed', async () => {
    const adminToken = 'admin-secret-token-9999';
    const srv = createVoiceGuardServer({
      port: 0,
      host: '127.0.0.1',
      adminApiToken: adminToken,
      twilioAuthToken: 'twilio-secret-token-9999',
      verifyTwilioSignature: true,
    });
    const { baseUrl } = await srv.start();
    try {
      const commaAuth = await fetch(`${baseUrl}/api/sessions`, {
        headers: { Authorization: `Bearer ${adminToken}, Bearer forged` },
      });
      expect(commaAuth.status).toBe(401);

      const commaCustom = await fetch(`${baseUrl}/api/sessions`, {
        headers: { 'X-VoiceGuard-Token': `${adminToken}, forged` },
      });
      expect(commaCustom.status).toBe(401);

      const exactOk = await fetch(`${baseUrl}/api/sessions`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      expect(exactOk.status).toBe(200);
    } finally {
      await srv.close();
    }
  });

  it('returns 400 Bad Request instead of 500 on malformed HTTP request URLs', async () => {
    const srv = createVoiceGuardServer({
      port: 0,
      host: '127.0.0.1',
      adminApiToken: 'a'.repeat(20),
      twilioAuthToken: 'b'.repeat(20),
    });
    const { port } = await srv.start();
    try {
      const status = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          { host: '127.0.0.1', port, path: 'http://[::1', method: 'GET' },
          (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode ?? 0));
          },
        );
        req.on('error', reject);
        req.end();
      });
      expect(status).toBe(400);
    } finally {
      await srv.close();
    }
  });

  it('fences stale failed async LLM errors after a ConversationRelay barge-in interrupt', async () => {
    let rejectPrompt!: (err: Error) => void;
    let promptStarted!: () => void;
    const started = new Promise<void>((r) => {
      promptStarted = r;
    });

    const failingLlm: VoiceLlmProvider = {
      provider: 'openai',
      model: 'mock-test',
      proposeAction: async () => {
        throw new Error('should not be called when handleVoiceTurnAsync rejects externally');
      },
    };

    const srv = createVoiceGuardServer({
      port: 0,
      host: '127.0.0.1',
      adminApiToken: 'a'.repeat(20),
      twilioAuthToken: 'b'.repeat(20),
      verifyTwilioSignature: false,
      llmProvider: failingLlm,
    });
    const { wsBaseUrl } = await srv.start();
    try {
      const ws = new WebSocket(`${wsBaseUrl}/ws/conversation-relay`);
      const received: string[] = [];
      ws.on('message', (data) => {
        received.push(data.toString('utf8'));
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });

      ws.send(
        JSON.stringify({
          type: 'setup',
          callSid: 'CA_STALE_ERR_01',
          sessionId: 'MZ_STALE_ERR_01',
        }),
      );
      await new Promise((r) => setTimeout(r, 30));
      const session = srv.sessions.get('CA_STALE_ERR_01');
      expect(session).toBeDefined();

      // Inject a delayed rejection on handleVoiceTurnAsync to simulate an unexpected async failure.
      session!.handleVoiceTurnAsync = () =>
        new Promise((_resolve, reject) => {
          rejectPrompt = reject;
          promptStarted();
        });

      ws.send(
        JSON.stringify({
          type: 'prompt',
          callSid: 'CA_STALE_ERR_01',
          voicePrompt: 'Check my order status',
          last: true,
        }),
      );
      await started;

      // Caller barges in before the delayed error settles.
      ws.send(
        JSON.stringify({
          type: 'interrupt',
          callSid: 'CA_STALE_ERR_01',
          utteranceUntilInterrupt: 'Hold on',
          durationUntilInterruptMs: 120,
        }),
      );
      await new Promise((r) => setTimeout(r, 30));

      rejectPrompt(new Error('delayed upstream failure'));
      await new Promise((r) => setTimeout(r, 40));

      expect(received).toEqual([]);
      expect(
        session!.ledger.receipts.some((r) => r.payload['code'] === 'RELAY_LLM_ERROR'),
      ).toBe(true);
      ws.close();
    } finally {
      await srv.close();
    }
  });
});
