import { describe, expect, it } from 'vitest';
import { AuditLedger, GENESIS_HASH } from '../src/core/auditLedger.js';
import { canonicalJsonString } from '../src/core/crypto.js';
import { loadServerEnv } from '../src/server/env.js';

describe('SHA-256 Hash-Chained AuditLedger', () => {
  it('links receipts from GENESIS_HASH and survives canonical JSONL roundtrip', () => {
    const ledger = new AuditLedger('CA3001');
    expect(ledger.headHash).toBe(GENESIS_HASH);

    const r0 = ledger.append({
      receiptId: 'rcpt_0001',
      turnId: 'turn_01',
      eventType: 'STREAM_START',
      timestampMs: 0,
      payload: { stream_sid: 'MZ3001' },
    });
    const r1 = ledger.append({
      receiptId: 'rcpt_0002',
      turnId: 'turn_01',
      eventType: 'TRANSCRIPT_PROMPT',
      timestampMs: 120.5,
      payload: { transcript: 'Check order ORD-9001', confidence: 0.98 },
    });

    expect(r0.prevHash).toBe(GENESIS_HASH);
    expect(r1.prevHash).toBe(r0.receiptHash);
    expect(ledger.verifyChain()).toEqual({ valid: true, reason: 'OK', checkedCount: 2 });

    const jsonl = ledger.exportJsonl();
    const reloaded = AuditLedger.fromJsonl('CA3001', jsonl);
    expect(reloaded.verifyChain()).toEqual({ valid: true, reason: 'OK', checkedCount: 2 });
    expect(reloaded.headHash).toBe(ledger.headHash);
  });

  it('normalizes integer and float timestamps identically during JSONL roundtrip', () => {
    const ledger = new AuditLedger('CA3002');
    ledger.append({
      receiptId: 'rcpt_int_ts',
      turnId: 'turn_01',
      eventType: 'AGENT_TURN_START',
      timestampMs: 100,
      payload: { epoch: 1 },
    });
    const reloaded = AuditLedger.fromJsonl('CA3002', ledger.exportJsonl());
    expect(reloaded.verifyChain().valid).toBe(true);
    expect(reloaded.headHash).toBe(ledger.headHash);
  });

  it('detects payload tampering at exact failed sequence index', () => {
    const ledger = new AuditLedger('CA3003');
    ledger.append({
      receiptId: 'rcpt_0001',
      turnId: 'turn_01',
      eventType: 'TOOL_EXECUTED',
      timestampMs: 50,
      payload: { amount: 25 },
    });
    ledger.append({
      receiptId: 'rcpt_0002',
      turnId: 'turn_02',
      eventType: 'TOOL_DENIED',
      timestampMs: 80,
      payload: { reason_code: 'AMOUNT_LIMIT_EXCEEDED' },
    });

    const tamperedJsonl = ledger.exportJsonl().replace('"amount":25', '"amount":2500');
    const tampered = AuditLedger.fromJsonl('CA3003', tamperedJsonl);
    const verdict = tampered.verifyChain();
    expect(verdict.valid).toBe(false);
    expect(verdict.failedSequence).toBe(0);
    expect(verdict.reason).toContain('Tampered receipt_hash');
  });

  it('detects broken prev_hash linkage and callSid mismatch', () => {
    const ledger = new AuditLedger('CA3004');
    ledger.append({
      receiptId: 'rcpt_0001',
      turnId: 'turn_01',
      eventType: 'STREAM_START',
      timestampMs: 0,
      payload: {},
    });

    const brokenPrev = ledger.exportJsonl().replace(GENESIS_HASH, 'f'.repeat(64));
    const checkPrev = AuditLedger.fromJsonl('CA3004', brokenPrev).verifyChain();
    expect(checkPrev.valid).toBe(false);
    expect(checkPrev.reason).toContain('Broken prev_hash');

    const checkWrongSid = AuditLedger.fromJsonl('CA_OTHER', ledger.exportJsonl()).verifyChain();
    expect(checkWrongSid.valid).toBe(false);
    expect(checkWrongSid.reason).toContain('Call SID mismatch');
  });

  it('rejects duplicate receipt IDs and malformed JSONL', () => {
    const ledger = new AuditLedger('CA3005');
    ledger.append({
      receiptId: 'rcpt_dup',
      turnId: 't1',
      eventType: 'STREAM_START',
      timestampMs: 0,
      payload: {},
    });
    expect(() =>
      ledger.append({
        receiptId: 'rcpt_dup',
        turnId: 't2',
        eventType: 'STREAM_START',
        timestampMs: 10,
        payload: {},
      }),
    ).toThrow(/Duplicate receiptId/);

    expect(() => AuditLedger.fromJsonl('CA3005', '{"receipt_id":"only_one_field"}')).toThrow(
      /missing required fields/,
    );
  });

  it('exports a self-verifying JSON audit bundle', () => {
    const ledger = new AuditLedger('CA3006');
    ledger.append({
      receiptId: 'rcpt_1',
      turnId: 't1',
      eventType: 'STREAM_START',
      timestampMs: 0,
      payload: { ok: true },
    });
    const bundle = ledger.exportBundle();
    expect(bundle.schemaVersion).toBe('voiceguard.audit.v1');
    expect(bundle.callSid).toBe('CA3006');
    expect(bundle.receiptCount).toBe(1);
    expect(bundle.chainValid).toBe(true);
    expect(bundle.headHash).toBe(ledger.headHash);
  });

  it('canonicalJsonString sorts keys recursively, normalizes -0, and rejects NaN or circular references', () => {
    expect(canonicalJsonString({ b: 1, a: { d: -0, c: 2 } })).toBe('{"a":{"c":2,"d":0},"b":1}');
    expect(() => canonicalJsonString({ bad: Number.NaN })).toThrow(/Non-finite/);
    expect(() => canonicalJsonString({ bad: Number.POSITIVE_INFINITY })).toThrow(/Non-finite/);

    const circular: Record<string, unknown> = {};
    circular['self'] = circular;
    expect(() => canonicalJsonString(circular)).toThrow(/Circular reference/);
  });

  it('loadServerEnv applies safe production defaults without mutating process.env', () => {
    const cfg = loadServerEnv({
      PORT: '9090',
      PUBLIC_HOSTNAME: 'relay.example.com',
      PUBLIC_PROTOCOL: 'wss',
      VERIFY_TWILIO_SIGNATURE: 'true',
      MAX_MONETARY_AMOUNT: '150',
      MAX_SESSIONS: '250',
      WS_HEARTBEAT_INTERVAL_MS: '15000',
      VERIFIED_CALLER_NUMBERS: '+15550101234, +15550105678',
    });
    expect(cfg.port).toBe(9090);
    expect(cfg.publicHostname).toBe('relay.example.com');
    expect(cfg.publicProtocol).toBe('wss');
    expect(cfg.verifyTwilioSignature).toBe(true);
    expect(cfg.maxSessions).toBe(250);
    expect(cfg.wsHeartbeatIntervalMs).toBe(15000);
    expect(cfg.verifiedCallerNumbers).toEqual(['+15550101234', '+15550105678']);
    expect(cfg.defaultCallerVerified).toBe(false);
    expect(cfg.agentConfig.maxMonetaryAmount).toBe(150);

    expect(() => loadServerEnv({ PORT: '-1' })).toThrow(/PORT/);
    expect(() => loadServerEnv({ PORT: '70000' })).toThrow(/PORT/);
    expect(() => loadServerEnv({ MAX_SESSIONS: '0' })).toThrow(/MAX_SESSIONS/);
    expect(() => loadServerEnv({ WS_HEARTBEAT_INTERVAL_MS: '-5' })).toThrow(/WS_HEARTBEAT_INTERVAL_MS/);
  });
});
