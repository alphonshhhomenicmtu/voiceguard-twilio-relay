import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  BargeInController,
  computeFrameRms,
  createAgentConfig,
  createConversationRelayInterruptEvent,
  createMediaFrameEvent,
  createOutboundTTSChunk,
  decodeBase64Strict,
  decodeMulawToPcm16,
  encodeBase64,
  encodePcm16ToMulaw,
  sha256Hex,
  synthesizeMulawFrameB64,
  toTwilioClearPacket,
} from '../src/core/index.js';

describe('FIPS 180-4 SHA-256, G.711 mu-law codec, and Sub-500ms Barge-In FSM', () => {
  it('pure TypeScript sha256Hex matches Node crypto SHA-256 byte-for-byte', () => {
    const vectors = [
      '',
      'abc',
      'VoiceGuard Relay Twilio ConversationRelay',
      'a'.repeat(55),
      'a'.repeat(56),
      'a'.repeat(64),
      'a'.repeat(1000),
      'UTF-8 café € — deterministic',
    ];
    for (const input of vectors) {
      const nodeDigest = createHash('sha256').update(input, 'utf8').digest('hex');
      expect(sha256Hex(input)).toBe(nodeDigest);
    }
  });

  it('roundtrips ITU-T G.711 mu-law silence and speech tones within RMS bounds', () => {
    const silencePcm = new Int16Array(160);
    const silenceRms = computeFrameRms(decodeMulawToPcm16(encodePcm16ToMulaw(silencePcm)));
    expect(silenceRms).toBeLessThan(0.002);

    const loudPcm = new Int16Array(160);
    for (let i = 0; i < 160; i++) {
      loudPcm[i] = Math.trunc(16000 * Math.sin((2 * Math.PI * 440 * i) / 8000));
    }
    const loudRms = computeFrameRms(decodeMulawToPcm16(encodePcm16ToMulaw(loudPcm)));
    expect(loudRms).toBeGreaterThan(0.25);
    expect(loudRms).toBeLessThanOrEqual(1.0);
    expect(computeFrameRms([])).toBe(0);
  });

  it('strict base64 decoder roundtrips valid bytes and rejects malformed payloads', () => {
    const sample = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);
    const b64 = encodeBase64(sample);
    expect(Array.from(decodeBase64Strict(b64))).toEqual(Array.from(sample));

    expect(() => decodeBase64Strict('')).toThrow();
    expect(() => decodeBase64Strict('!!!not-base64!!!')).toThrow();
    expect(() => decodeBase64Strict('abc')).toThrow();
    expect(() => decodeBase64Strict('A=AA')).toThrow();
  });

  it('triggers sub-500ms barge-in, does not double-count detectionWindowMs, and fences stale TTS', () => {
    const cfg = createAgentConfig({
      vadEnergyThreshold: 0.05,
      vadConsecutiveFrames: 3,
      frameDurationMs: 20,
      bargeInBudgetMs: 500,
    });
    const ctrl = new BargeInController('CA1001', 'MZ1001', cfg);

    const epoch1 = ctrl.startAgentResponse('turn_001');
    expect(epoch1).toBe(1);
    expect(ctrl.state).toBe('AGENT_SPEAKING');

    const validChunk = createOutboundTTSChunk({
      streamSid: 'MZ1001',
      turnId: 'turn_001',
      epoch: epoch1,
      sequenceNumber: 0,
      textDelta: 'Hello caller',
    });
    expect(ctrl.canEmitTTSChunk(validChunk)).toBe(true);

    const loudB64 = synthesizeMulawFrameB64(11000);
    let lastResult = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ1001', sequenceNumber: 0, timestampMs: 200, payloadB64: loudB64 }),
      22,
    );
    expect(lastResult.clearCommand).toBeNull();

    lastResult = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ1001', sequenceNumber: 1, timestampMs: 220, payloadB64: loudB64 }),
      22,
    );
    expect(lastResult.clearCommand).toBeNull();

    lastResult = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ1001', sequenceNumber: 2, timestampMs: 240, payloadB64: loudB64 }),
      22,
    );

    expect(lastResult.clearCommand).not.toBeNull();
    expect(toTwilioClearPacket(lastResult.clearCommand!)).toEqual({
      event: 'clear',
      streamSid: 'MZ1001',
    });

    const ev = lastResult.event!;
    expect(ev.previousEpoch).toBe(1);
    expect(ev.newEpoch).toBe(2);
    expect(ev.detectedAtMs).toBe(240);
    // Regression check: cancelledAtMs = 240 + 22 = 262 (never 322!)
    expect(ev.cancelledAtMs).toBe(262);
    expect(ev.latencyMs).toBe(82);
    expect(ev.withinBudget).toBe(true);
    expect(ctrl.state).toBe('CANCELLED');

    const staleChunk = createOutboundTTSChunk({
      streamSid: 'MZ1001',
      turnId: 'turn_001',
      epoch: epoch1,
      sequenceNumber: 1,
      textDelta: 'Stale tail audio',
    });
    expect(ctrl.canEmitTTSChunk(staleChunk)).toBe(false);
    expect(ctrl.droppedStaleChunks).toBe(1);
    expect(ctrl.p95LatencyMs()).toBe(82);
  });

  it('ignores transient audio clicks without false-triggering barge-in', () => {
    const cfg = createAgentConfig({ vadEnergyThreshold: 0.05, vadConsecutiveFrames: 3 });
    const ctrl = new BargeInController('CA1002', 'MZ1002', cfg);
    ctrl.startAgentResponse('turn_001');

    const loud = synthesizeMulawFrameB64(12000);
    const quiet = synthesizeMulawFrameB64(0);
    const pattern = [loud, loud, quiet, loud, loud, quiet];

    pattern.forEach((payloadB64, idx) => {
      const res = ctrl.ingestMediaFrame(
        createMediaFrameEvent({ streamSid: 'MZ1002', sequenceNumber: idx, timestampMs: idx * 20, payloadB64 }),
      );
      expect(res.clearCommand).toBeNull();
      expect(res.event).toBeNull();
    });

    expect(ctrl.state).toBe('AGENT_SPEAKING');
    expect(ctrl.generationEpoch).toBe(1);
  });

  it('safely handles malformed and empty media frames without crashing', () => {
    const ctrl = new BargeInController('CA1003', 'MZ1003', createAgentConfig());
    ctrl.startAgentResponse('turn_001');

    const r1 = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ1003', sequenceNumber: 0, timestampMs: 0, payloadB64: '' }),
    );
    const r2 = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ1003', sequenceNumber: 1, timestampMs: 20, payloadB64: '!!!invalid!!!' }),
    );
    expect(r1.clearCommand).toBeNull();
    expect(r2.clearCommand).toBeNull();
    expect(ctrl.malformedMediaFrames).toBe(1);
    expect(ctrl.state).toBe('AGENT_SPEAKING');
  });

  it('ignores outbound track or foreign streamSid frames', () => {
    const ctrl = new BargeInController('CA1004', 'MZ1004', createAgentConfig({ vadConsecutiveFrames: 1 }));
    ctrl.startAgentResponse('turn_001');
    const loud = synthesizeMulawFrameB64(14000);

    const foreign = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ_OTHER', sequenceNumber: 0, timestampMs: 0, payloadB64: loud }),
    );
    const outbound = ctrl.ingestMediaFrame(
      createMediaFrameEvent({
        streamSid: 'MZ1004',
        sequenceNumber: 1,
        timestampMs: 20,
        payloadB64: loud,
        track: 'outbound',
      }),
    );
    expect(foreign.clearCommand).toBeNull();
    expect(outbound.clearCommand).toBeNull();
    expect(ctrl.state).toBe('AGENT_SPEAKING');
  });

  it('handles native ConversationRelay interrupts and ignores duplicate interrupts when not speaking', () => {
    const ctrl = new BargeInController('CA1005', 'MZ1005', createAgentConfig());
    ctrl.startAgentResponse('turn_001');

    const first = ctrl.handleRelayInterrupt(
      createConversationRelayInterruptEvent({
        callSid: 'CA1005',
        utteranceUntilInterrupt: 'Hold on stop',
        durationUntilInterruptMs: 110,
        timestampMs: 300,
      }),
      15,
    );
    expect(first.clearCommand?.epoch).toBe(2);
    expect(first.event?.latencyMs).toBe(15);
    expect(first.event?.cancelledAtMs).toBe(315);

    // Duplicate interrupt while already CANCELLED must NOT advance epoch or pollute p95!
    const dup = ctrl.handleRelayInterrupt(
      createConversationRelayInterruptEvent({
        callSid: 'CA1005',
        utteranceUntilInterrupt: 'Hold on stop',
        durationUntilInterruptMs: 110,
        timestampMs: 320,
      }),
      450,
    );
    expect(dup.clearCommand).toBeNull();
    expect(dup.event).toBeNull();
    expect(ctrl.generationEpoch).toBe(2);
    expect(ctrl.ignoredDuplicateInterrupts).toBe(1);
    expect(ctrl.p95LatencyMs()).toBe(15);
  });

  it('throws on CallSid mismatch during ConversationRelay interrupt', () => {
    const ctrl = new BargeInController('CA1006', 'MZ1006', createAgentConfig());
    ctrl.startAgentResponse('turn_001');
    expect(() =>
      ctrl.handleRelayInterrupt(
        createConversationRelayInterruptEvent({
          callSid: 'CA_ATTACKER',
          utteranceUntilInterrupt: 'x',
          durationUntilInterruptMs: 10,
          timestampMs: 100,
        }),
      ),
    ).toThrow(/Call SID mismatch/);
  });

  it('computes p50, p95, max latency and SLA compliance accurately across multiple interrupts', () => {
    const ctrl = new BargeInController('CA1007', 'MZ1007', createAgentConfig({ bargeInBudgetMs: 500 }));
    const dispatches = [12, 20, 35, 48, 90];
    dispatches.forEach((d, idx) => {
      ctrl.startAgentResponse(`turn_${idx}`);
      ctrl.handleRelayInterrupt(
        createConversationRelayInterruptEvent({
          callSid: 'CA1007',
          utteranceUntilInterrupt: 'stop',
          durationUntilInterruptMs: 80,
          timestampMs: 100 + idx * 100,
        }),
        d,
      );
    });
    expect(ctrl.p50LatencyMs()).toBe(35);
    expect(ctrl.p95LatencyMs()).toBe(90);
    expect(ctrl.maxLatencyMs()).toBe(90);
    expect(ctrl.slaComplianceRate()).toBe(1);
  });

  it('finishAgentResponse only transitions to IDLE when epoch matches', () => {
    const ctrl = new BargeInController('CA1008', 'MZ1008', createAgentConfig());
    const epoch = ctrl.startAgentResponse('turn_1');
    expect(ctrl.finishAgentResponse(epoch + 1)).toBe(false);
    expect(ctrl.state).toBe('AGENT_SPEAKING');
    expect(ctrl.finishAgentResponse(epoch)).toBe(true);
    expect(ctrl.state).toBe('IDLE');
  });

  it('drops duplicate and out-of-order Media Streams frames so jitter cannot false-trigger barge-in', () => {
    const ctrl = new BargeInController(
      'CA1009',
      'MZ1009',
      createAgentConfig({ vadEnergyThreshold: 0.05, vadConsecutiveFrames: 3 }),
    );
    ctrl.startAgentResponse('turn_1');
    const loud = synthesizeMulawFrameB64(14000);

    // Send seq 10 three times and an older seq 9 -> only 1 unique monotonic frame accepted
    for (const seq of [10, 10, 10, 9]) {
      const res = ctrl.ingestMediaFrame(
        createMediaFrameEvent({ streamSid: 'MZ1009', sequenceNumber: seq, timestampMs: seq * 20, payloadB64: loud }),
        5,
      );
      expect(res.clearCommand).toBeNull();
    }
    expect(ctrl.droppedOutOfOrderFrames).toBe(3);
    expect(ctrl.state).toBe('AGENT_SPEAKING');

    // Sending 2 more strictly increasing frames completes the 3-frame window
    expect(
      ctrl.ingestMediaFrame(
        createMediaFrameEvent({ streamSid: 'MZ1009', sequenceNumber: 11, timestampMs: 220, payloadB64: loud }),
        5,
      ).clearCommand,
    ).toBeNull();
    const trigger = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ1009', sequenceNumber: 12, timestampMs: 240, payloadB64: loud }),
      5,
    );
    expect(trigger.clearCommand).not.toBeNull();
    expect(ctrl.state).toBe('CANCELLED');
  });

  it('rebinds streamSid cleanly on reconnect, fences pre-disconnect TTS, and allows fresh barge-in', () => {
    const ctrl = new BargeInController(
      'CA1010',
      'MZ_OLD',
      createAgentConfig({ vadEnergyThreshold: 0.05, vadConsecutiveFrames: 2 }),
    );
    const epoch1 = ctrl.startAgentResponse('turn_1');
    const loud = synthesizeMulawFrameB64(14000);
    ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ_OLD', sequenceNumber: 5, timestampMs: 100, payloadB64: loud }),
    );

    const rebound = ctrl.rebindStream('MZ_NEW');
    expect(rebound.previousStreamSid).toBe('MZ_OLD');
    expect(rebound.streamSid).toBe('MZ_NEW');
    expect(rebound.epoch).toBe(epoch1 + 1);
    expect(ctrl.state).toBe('CANCELLED');

    // Old stream TTS chunk must be dropped
    expect(
      ctrl.canEmitTTSChunk(
        createOutboundTTSChunk({
          streamSid: 'MZ_OLD',
          turnId: 'turn_1',
          epoch: epoch1,
          sequenceNumber: 1,
          textDelta: 'stale',
        }),
      ),
    ).toBe(false);

    // Start speaking on rebound stream and confirm sequence numbering resets cleanly from 1
    ctrl.startAgentResponse('turn_2');
    expect(
      ctrl.ingestMediaFrame(
        createMediaFrameEvent({ streamSid: 'MZ_NEW', sequenceNumber: 1, timestampMs: 20, payloadB64: loud }),
      ).clearCommand,
    ).toBeNull();
    const res = ctrl.ingestMediaFrame(
      createMediaFrameEvent({ streamSid: 'MZ_NEW', sequenceNumber: 2, timestampMs: 40, payloadB64: loud }),
      8,
    );
    expect(res.clearCommand?.streamSid).toBe('MZ_NEW');
  });
});
