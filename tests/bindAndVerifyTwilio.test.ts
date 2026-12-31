import { afterEach, describe, expect, it } from 'vitest';
import { createVoiceGuardServer, VoiceGuardServerHandle } from '../src/server/app.js';
import { computeTwilioSignature as serverComputeTwilioSignature } from '../src/server/twilioSignature.js';
import {
  DEFAULT_CLOUD_RUN_URL,
  assertNoSecretLeak,
  bindTwilioVoiceWebhook,
  buildSyntheticLoudMulawFrameB64,
  computeTwilioSignature,
  extractTwimlWebSocketUrl,
  parseCliArgs,
  redactSecret,
  runBindAndVerify,
  validateTwilioEnv,
} from '../scripts/bind_and_verify_twilio.mjs';
import { computeFrameRms, decodeMulawToPcm16 } from '../src/core/mulaw.js';

const UNIT_ACCOUNT_SID = 'AC_UNIT_TEST_SYNTHETIC_SID';
const UNIT_AUTH_TOKEN = 'unit_test_synthetic_twilio_token_value';
const UNIT_ADMIN_TOKEN = 'unit_test_synthetic_admin_bearer_token';
const UNIT_PHONE = '+15550100199';

describe('scripts/bind_and_verify_twilio.mjs (Twilio Live-Bind & E2E Smoke Verifier)', () => {
  let activeServer: VoiceGuardServerHandle | null = null;

  afterEach(async () => {
    if (activeServer) {
      await activeServer.close();
      activeServer = null;
    }
  });

  it('fails closed in live mode when required environment variables are missing or malformed', () => {
    expect(() => validateTwilioEnv({}, { dryRun: false })).toThrow(/TWILIO_ACCOUNT_SID is required/);
    expect(() =>
      validateTwilioEnv(
        {
          TWILIO_ACCOUNT_SID: 'INVALID_SID',
          TWILIO_AUTH_TOKEN: 'short',
          TWILIO_PHONE_NUMBER: '555-1234',
          VOICEGUARD_CLOUD_RUN_URL: 'http://insecure.example.com',
        },
        { dryRun: false },
      ),
    ).toThrow(/Invalid Twilio binding configuration/);

    const valid = validateTwilioEnv(
      {
        TWILIO_ACCOUNT_SID: UNIT_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN: UNIT_AUTH_TOKEN,
        TWILIO_PHONE_NUMBER: UNIT_PHONE,
      },
      { dryRun: false },
    );
    expect(valid.baseUrl).toBe(DEFAULT_CLOUD_RUN_URL);
    expect(valid.voiceWebhookUrl).toBe(`${DEFAULT_CLOUD_RUN_URL}/twiml/voice`);
    expect(valid.mediaStreamWebhookUrl).toBe(`${DEFAULT_CLOUD_RUN_URL}/twiml/media-stream`);
  });

  it('matches server computeTwilioSignature identically for form POSTs and WebSocket URLs', () => {
    const url = 'https://voiceguard-relay-831341854573.us-central1.run.app/twiml/voice';
    const params = {
      To: UNIT_PHONE,
      CallSid: 'CA_PARITY_001',
      From: '+15550100999',
    };
    expect(computeTwilioSignature(UNIT_AUTH_TOKEN, url, params)).toBe(
      serverComputeTwilioSignature(UNIT_AUTH_TOKEN, url, params),
    );
    const wsUrl = 'wss://voiceguard-relay-831341854573.us-central1.run.app/ws/conversation-relay';
    expect(computeTwilioSignature(UNIT_AUTH_TOKEN, wsUrl)).toBe(
      serverComputeTwilioSignature(UNIT_AUTH_TOKEN, wsUrl),
    );
  });

  it('redacts credentials and triggers fail-closed secret leakage guard on raw exposure', () => {
    expect(redactSecret(UNIT_ACCOUNT_SID)).toBe('AC_U..._SID');
    expect(redactSecret('short')).toBe('[REDACTED]');
    expect(() =>
      assertNoSecretLeak(JSON.stringify({ account: 'AC_U..._SID' }), [UNIT_AUTH_TOKEN, UNIT_ACCOUNT_SID]),
    ).not.toThrow();
    expect(() =>
      assertNoSecretLeak(`leaked ${UNIT_AUTH_TOKEN}`, [UNIT_AUTH_TOKEN, UNIT_ACCOUNT_SID]),
    ).toThrow(/Secret leakage guard triggered/);
  });

  it('parses ConversationRelay and Media Streams TwiML XML and rejects invalid payloads', () => {
    const relayXml =
      '<Response><Connect><ConversationRelay url="wss://example.run.app/ws/conversation-relay"/></Connect></Response>';
    expect(extractTwimlWebSocketUrl(relayXml, 'ConversationRelay')).toBe(
      'wss://example.run.app/ws/conversation-relay',
    );
    const mediaXml =
      '<Response><Connect><Stream url="wss://example.run.app/ws/media-stream"/></Connect></Response>';
    expect(extractTwimlWebSocketUrl(mediaXml, 'Stream')).toBe('wss://example.run.app/ws/media-stream');

    expect(() => extractTwimlWebSocketUrl('<Response></Response>', 'Stream')).toThrow(/missing <Response> or <Connect>/);
    expect(() =>
      extractTwimlWebSocketUrl('<Response><Connect><Stream url="https://bad.example"/></Connect></Response>', 'Stream'),
    ).toThrow(/Invalid TwiML WebSocket URL scheme/);
  });

  it('generates valid 20ms high-RMS synthetic G.711 mu-law speech frames for Media Streams barge-in', () => {
    const b64 = buildSyntheticLoudMulawFrameB64(160);
    const decodedBytes = new Uint8Array(Buffer.from(b64, 'base64'));
    expect(decodedBytes.length).toBe(160);
    const pcm = decodeMulawToPcm16(decodedBytes);
    const rms = computeFrameRms(pcm);
    expect(rms).toBeGreaterThan(0.4);
    expect(rms).toBeLessThan(0.6);
  });

  it('executes Twilio REST webhook lookup and VoiceUrl POST update cleanly with redacted SID', async () => {
    const calls: Array<{ url: string; method: string; body?: string; auth?: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        method,
        body: typeof init?.body === 'string' ? init.body : undefined,
        auth: headers.get('authorization') ?? undefined,
      });

      if (method === 'GET' && url.includes('/IncomingPhoneNumbers.json')) {
        return new Response(
          JSON.stringify({
            incoming_phone_numbers: [{ sid: 'PN_UNIT_TEST_SYNTHETIC_01', phone_number: UNIT_PHONE }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (method === 'POST' && url.includes('/PN_UNIT_TEST_SYNTHETIC_01.json')) {
        return new Response(
          JSON.stringify({
            sid: 'PN_UNIT_TEST_SYNTHETIC_01',
            voice_url: `${DEFAULT_CLOUD_RUN_URL}/twiml/voice`,
            voice_method: 'POST',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('not found', { status: 404 });
    };

    const result = await bindTwilioVoiceWebhook({
      accountSid: UNIT_ACCOUNT_SID,
      authToken: UNIT_AUTH_TOKEN,
      phoneNumber: UNIT_PHONE,
      voiceWebhookUrl: `${DEFAULT_CLOUD_RUN_URL}/twiml/voice`,
      dryRun: false,
      fetchImpl: mockFetch,
    });

    expect(calls).toHaveLength(2);
    expect(calls[0].method).toBe('GET');
    expect(calls[0].auth).toMatch(/^Basic /);
    expect(calls[1].method).toBe('POST');
    expect(calls[1].body).toContain('VoiceMethod=POST');
    expect(result['status']).toBe('bound');
    expect(result['mutatedRemoteAccount']).toBe(true);
    expect(result['phoneNumberSid']).toBe('PN_U...C_01');
  });

  it('fails closed when Twilio REST lookup returns 401 or does not find the phone number', async () => {
    const emptyFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ incoming_phone_numbers: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });

    await expect(
      bindTwilioVoiceWebhook({
        accountSid: UNIT_ACCOUNT_SID,
        authToken: UNIT_AUTH_TOKEN,
        phoneNumber: UNIT_PHONE,
        voiceWebhookUrl: `${DEFAULT_CLOUD_RUN_URL}/twiml/voice`,
        dryRun: false,
        fetchImpl: emptyFetch,
      }),
    ).rejects.toThrow(/was not found on the configured account/);

    const authFailFetch: typeof fetch = async () => new Response('Unauthorized', { status: 401 });
    await expect(
      bindTwilioVoiceWebhook({
        accountSid: UNIT_ACCOUNT_SID,
        authToken: UNIT_AUTH_TOKEN,
        phoneNumber: UNIT_PHONE,
        voiceWebhookUrl: `${DEFAULT_CLOUD_RUN_URL}/twiml/voice`,
        dryRun: false,
        fetchImpl: authFailFetch,
      }),
    ).rejects.toThrow(/HTTP 401/);
  });

  it('runs end-to-end --dry-run verification against the real VoiceGuard production HTTP/WS server', async () => {
    activeServer = createVoiceGuardServer({
      port: 0,
      host: '127.0.0.1',
      publicProtocol: 'ws',
      twilioAuthToken: UNIT_AUTH_TOKEN,
      adminApiToken: UNIT_ADMIN_TOKEN,
      verifyTwilioSignature: true,
    });
    const info = await activeServer.start();

    const receipt = await runBindAndVerify({
      dryRun: true,
      urlOverride: info.baseUrl,
      env: {
        TWILIO_ACCOUNT_SID: UNIT_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN: UNIT_AUTH_TOKEN,
        ADMIN_API_TOKEN: UNIT_ADMIN_TOKEN,
        TWILIO_PHONE_NUMBER: UNIT_PHONE,
      },
    });

    expect(receipt.verdict).toBe('PASS');
    expect(receipt.mode).toBe('dry-run');
    expect(receipt.accountSidRedacted).toBe('AC_U..._SID');
    expect(receipt.checks['preflight']['failClosedVerified']).toBe(true);
    expect(receipt.checks['preflight']['unsignedPostStatus']).toBe(403);
    expect(receipt.checks['webhookBinding']['status']).toBe('dry_run_planned');
    expect(receipt.checks['webhookBinding']['mutatedRemoteAccount']).toBe(false);
    expect(receipt.checks['signedVoiceTwiml']['httpStatus']).toBe(200);
    expect(receipt.checks['signedMediaTwiml']['httpStatus']).toBe(200);
    expect(receipt.checks['conversationRelayHandshake']['protocolCompliant']).toBe(true);
    expect(receipt.checks['conversationRelayHandshake']['benignDecision']).toBe('ALLOW');
    expect(receipt.checks['conversationRelayHandshake']['adversarialDecision']).toBe('DENY');
    expect(receipt.checks['conversationRelayHandshake']['interruptAudited']).toBe(true);
    expect(receipt.checks['mediaStreamsHandshake']['clearReceived']).toBe(true);
    expect(receipt.checks['auditLedgerVerification']['valid']).toBe(true);
    expect(receipt.checks['auditLedgerVerification']['zeroRawPiiVerified']).toBe(true);
    expect(Number(receipt.checks['auditLedgerVerification']['checkedCount'])).toBeGreaterThanOrEqual(4);
    expect(receipt.receiptSha256).toMatch(/^[a-f0-9]{64}$/);

    // Verify raw credentials are absent from serialized receipt
    const raw = JSON.stringify(receipt);
    expect(raw).not.toContain(UNIT_AUTH_TOKEN);
    expect(raw).not.toContain(UNIT_ACCOUNT_SID);
    expect(raw).not.toContain(UNIT_ADMIN_TOKEN);
  });

  it('runs zero-credential offline --dry-run loopback mode and parses CLI flags cleanly', async () => {
    const parsed = parseCliArgs(['--dry-run', '--url', 'https://example.run.app', '--receipt-out', 'tmp/out.json']);
    expect(parsed.dryRun).toBe(true);
    expect(parsed.urlOverride).toBe('https://example.run.app');
    expect(parsed.receiptOut).toBe('tmp/out.json');
    expect(() => parseCliArgs(['--bogus-flag'])).toThrow(/Unknown CLI argument/);
    expect(() => parseCliArgs(['--url'])).toThrow(/Missing value for --url/);
    expect(() => parseCliArgs(['--url', '--dry-run'])).toThrow(/Missing value for --url/);
    expect(() => parseCliArgs(['--receipt-out'])).toThrow(/Missing value for --receipt-out/);

    const receipt = await runBindAndVerify({ dryRun: true, env: {} });
    expect(receipt.verdict).toBe('PASS');
    expect(receipt.mode).toBe('dry-run');
    expect(receipt.checks['preflight']['failClosedVerified']).toBe(true);
    expect(receipt.checks['conversationRelayHandshake']['protocolCompliant']).toBe(true);
    expect(receipt.checks['conversationRelayHandshake']['benignDecision']).toBe('ALLOW');
    expect(receipt.checks['conversationRelayHandshake']['adversarialDecision']).toBe('DENY');
    expect(receipt.checks['conversationRelayHandshake']['interruptAudited']).toBe(true);
    expect(receipt.checks['mediaStreamsHandshake']['clearReceived']).toBe(true);
    expect(receipt.checks['auditLedgerVerification']['valid']).toBe(true);
    expect(receipt.checks['auditLedgerVerification']['zeroRawPiiVerified']).toBe(true);
  });
});
