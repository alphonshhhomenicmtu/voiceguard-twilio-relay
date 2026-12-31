import { AgentConfig, assertFiniteNumber, validateExactId } from './config.js';
import { computeFrameRms, decodeBase64Strict, decodeMulawToPcm16 } from './mulaw.js';
import {
  ConversationRelayInterruptEvent,
  MediaFrameEvent,
  OutboundClearCommand,
  OutboundTTSChunk,
  createOutboundClearCommand,
} from './protocol.js';

export type BargeInState = 'IDLE' | 'AGENT_SPEAKING' | 'CANCELLED';

export interface BargeInEvent {
  readonly callSid: string;
  readonly streamSid: string;
  readonly previousEpoch: number;
  readonly newEpoch: number;
  readonly detectedAtMs: number;
  readonly cancelledAtMs: number;
  readonly latencyMs: number;
  readonly withinBudget: boolean;
  readonly triggerRms: number;
  readonly reason: 'vad_media_barge_in' | 'conversation_relay_interrupt';
}

export interface MediaFrameTelemetry {
  readonly sequenceNumber: number;
  readonly timestampMs: number;
  readonly rms: number;
  readonly threshold: number;
  readonly aboveThreshold: boolean;
  readonly consecutiveSpeechFrames: number;
  readonly triggeredBargeIn: boolean;
}

export interface BargeInIngestResult {
  readonly clearCommand: OutboundClearCommand | null;
  readonly event: BargeInEvent | null;
  readonly rms: number;
}

const MAX_RETAINED_BARGE_EVENTS = 1000;

/**
 * Real-time sub-500ms barge-in detector and monotonic epoch fencer for
 * Twilio Media Streams (8kHz G.711 mu-law) and Twilio ConversationRelay.
 */
export class BargeInController {
  readonly callSid: string;
  private _streamSid: string;
  readonly config: AgentConfig;

  private _state: BargeInState = 'IDLE';
  private _generationEpoch = 0;
  private _activeTurnId: string | null = null;
  private _consecutiveSpeechFrames = 0;
  private _lastInboundSeq = -1;
  private _droppedOutOfOrderFrames = 0;
  private _droppedStaleChunks = 0;
  private _malformedMediaFrames = 0;
  private _ignoredDuplicateInterrupts = 0;
  private _totalEventsCount = 0;
  private _withinBudgetEventsCount = 0;
  private readonly _events: BargeInEvent[] = [];
  private readonly _frameTelemetry: MediaFrameTelemetry[] = [];

  constructor(callSid: string, streamSid: string, config: AgentConfig) {
    this.callSid = validateExactId(callSid, 'callSid');
    this._streamSid = validateExactId(streamSid, 'streamSid');
    this.config = config;
  }

  get streamSid(): string {
    return this._streamSid;
  }

  get state(): BargeInState {
    return this._state;
  }

  get generationEpoch(): number {
    return this._generationEpoch;
  }

  get activeTurnId(): string | null {
    return this._activeTurnId;
  }

  get consecutiveSpeechFrames(): number {
    return this._consecutiveSpeechFrames;
  }

  get droppedStaleChunks(): number {
    return this._droppedStaleChunks;
  }

  get droppedOutOfOrderFrames(): number {
    return this._droppedOutOfOrderFrames;
  }

  get malformedMediaFrames(): number {
    return this._malformedMediaFrames;
  }

  get ignoredDuplicateInterrupts(): number {
    return this._ignoredDuplicateInterrupts;
  }

  get totalEventsCount(): number {
    return this._totalEventsCount;
  }

  get events(): readonly BargeInEvent[] {
    return [...this._events];
  }

  get frameTelemetry(): readonly MediaFrameTelemetry[] {
    return [...this._frameTelemetry];
  }

  /**
   * Rebind the controller to a new Twilio StreamSid or ConversationRelay sessionId
   * after a WebSocket reconnect while preserving monotonic epoch fencing.
   */
  rebindStream(newStreamSid: string): { previousStreamSid: string; streamSid: string; epoch: number } {
    const cleanStreamSid = validateExactId(newStreamSid, 'streamSid');
    const previousStreamSid = this._streamSid;
    this._streamSid = cleanStreamSid;
    this._consecutiveSpeechFrames = 0;
    this._lastInboundSeq = -1;
    if (this._state === 'AGENT_SPEAKING') {
      // Advance epoch on reconnect while speaking so pre-disconnect TTS audio cannot bleed across streams.
      this._generationEpoch += 1;
      this._state = 'CANCELLED';
      this._activeTurnId = null;
    }
    return {
      previousStreamSid,
      streamSid: this._streamSid,
      epoch: this._generationEpoch,
    };
  }

  /**
   * Transition to AGENT_SPEAKING with a fresh monotonic generation epoch.
   */
  startAgentResponse(turnId: string): number {
    const cleanTurn = validateExactId(turnId, 'turnId');
    this._generationEpoch += 1;
    this._activeTurnId = cleanTurn;
    this._state = 'AGENT_SPEAKING';
    this._consecutiveSpeechFrames = 0;
    return this._generationEpoch;
  }

  /**
   * Complete an agent utterance cleanly back to IDLE only if the epoch matches.
   */
  finishAgentResponse(epoch: number): boolean {
    if (epoch !== this._generationEpoch || this._state !== 'AGENT_SPEAKING') {
      return false;
    }
    this._state = 'IDLE';
    this._activeTurnId = null;
    this._consecutiveSpeechFrames = 0;
    return true;
  }

  /**
   * Analyze a 20ms Twilio mu-law Media Streams frame and trigger immediate
   * epoch-fenced cancellation once sustained caller speech exceeds the VAD window.
   */
  ingestMediaFrame(frame: MediaFrameEvent, cancelDispatchMs = 0): BargeInIngestResult {
    const dispatchMs = assertFiniteNumber(cancelDispatchMs, 'cancelDispatchMs');
    if (dispatchMs < 0) {
      throw new RangeError('cancelDispatchMs must be non-negative');
    }

    if (frame.streamSid !== this._streamSid || frame.track !== 'inbound') {
      return { clearCommand: null, event: null, rms: 0 };
    }

    if (frame.sequenceNumber <= this._lastInboundSeq) {
      this._droppedOutOfOrderFrames += 1;
      return { clearCommand: null, event: null, rms: 0 };
    }
    this._lastInboundSeq = frame.sequenceNumber;

    if (typeof frame.payloadB64 !== 'string' || frame.payloadB64.length === 0) {
      this._consecutiveSpeechFrames = 0;
      return { clearCommand: null, event: null, rms: 0 };
    }

    let mulawBytes: Uint8Array;
    try {
      mulawBytes = decodeBase64Strict(frame.payloadB64);
    } catch {
      this._malformedMediaFrames += 1;
      this._consecutiveSpeechFrames = 0;
      return { clearCommand: null, event: null, rms: 0 };
    }

    if (mulawBytes.length === 0) {
      this._consecutiveSpeechFrames = 0;
      return { clearCommand: null, event: null, rms: 0 };
    }

    const pcm = decodeMulawToPcm16(mulawBytes);
    const rms = computeFrameRms(pcm);
    const aboveThreshold = rms >= this.config.vadEnergyThreshold;

    if (this._state !== 'AGENT_SPEAKING') {
      this._consecutiveSpeechFrames = 0;
      this._recordFrameTelemetry(frame, rms, aboveThreshold, false);
      return { clearCommand: null, event: null, rms };
    }

    if (aboveThreshold) {
      this._consecutiveSpeechFrames += 1;
    } else {
      this._consecutiveSpeechFrames = 0;
      this._recordFrameTelemetry(frame, rms, false, false);
      return { clearCommand: null, event: null, rms };
    }

    if (this._consecutiveSpeechFrames < this.config.vadConsecutiveFrames) {
      this._recordFrameTelemetry(frame, rms, true, false);
      return { clearCommand: null, event: null, rms };
    }

    const detectionWindowMs = this.config.vadConsecutiveFrames * this.config.frameDurationMs;
    const latencyMs = detectionWindowMs + dispatchMs;
    // frame.timestampMs is already at the end of the N-frame detection window;
    // cancelledAtMs adds only cancelDispatchMs so detectionWindowMs is never double-counted.
    const { clearCommand, event } = this._triggerCancellation({
      detectedAtMs: frame.timestampMs,
      cancelledAtMs: frame.timestampMs + dispatchMs,
      latencyMs,
      triggerRms: rms,
      reason: 'vad_media_barge_in',
    });

    this._recordFrameTelemetry(frame, rms, true, true);
    return { clearCommand, event, rms };
  }

  /**
   * Process a native Twilio ConversationRelay `interrupt` event.
   * Ignores duplicate interrupts arriving while the agent is not actively speaking.
   */
  handleRelayInterrupt(
    event: ConversationRelayInterruptEvent,
    cancelDispatchMs = 0,
  ): { clearCommand: OutboundClearCommand | null; event: BargeInEvent | null } {
    const dispatchMs = assertFiniteNumber(cancelDispatchMs, 'cancelDispatchMs');
    if (dispatchMs < 0) {
      throw new RangeError('cancelDispatchMs must be non-negative');
    }
    if (event.callSid !== this.callSid) {
      throw new RangeError(`Call SID mismatch: expected ${this.callSid}, got ${event.callSid}`);
    }
    if (this._state !== 'AGENT_SPEAKING') {
      this._ignoredDuplicateInterrupts += 1;
      return { clearCommand: null, event: null };
    }

    return this._triggerCancellation({
      detectedAtMs: event.timestampMs,
      cancelledAtMs: event.timestampMs + dispatchMs,
      latencyMs: dispatchMs,
      triggerRms: 1.0,
      reason: 'conversation_relay_interrupt',
    });
  }

  /**
   * Fence an outbound TTS chunk against the active speaking epoch and stream.
   */
  canEmitTTSChunk(chunk: OutboundTTSChunk): boolean {
    if (
      this._state === 'AGENT_SPEAKING' &&
      chunk.streamSid === this._streamSid &&
      chunk.epoch === this._generationEpoch
    ) {
      return true;
    }
    this._droppedStaleChunks += 1;
    return false;
  }

  p50LatencyMs(): number {
    return this._percentileLatency(0.5);
  }

  p95LatencyMs(): number {
    return this._percentileLatency(0.95);
  }

  p99LatencyMs(): number {
    return this._percentileLatency(0.99);
  }

  maxLatencyMs(): number {
    if (this._events.length === 0) {
      return 0;
    }
    return Math.max(...this._events.map((e) => e.latencyMs));
  }

  slaComplianceRate(): number {
    if (this._totalEventsCount === 0) {
      return 1;
    }
    return this._withinBudgetEventsCount / this._totalEventsCount;
  }

  private _percentileLatency(p: number): number {
    if (this._events.length === 0) {
      return 0;
    }
    const ordered = this._events.map((e) => e.latencyMs).sort((a, b) => a - b);
    const idx = Math.max(0, Math.min(ordered.length - 1, Math.ceil(p * ordered.length) - 1));
    return ordered[idx];
  }

  private _triggerCancellation(params: {
    detectedAtMs: number;
    cancelledAtMs: number;
    latencyMs: number;
    triggerRms: number;
    reason: 'vad_media_barge_in' | 'conversation_relay_interrupt';
  }): { clearCommand: OutboundClearCommand; event: BargeInEvent } {
    const previousEpoch = this._generationEpoch;
    this._generationEpoch += 1;
    this._state = 'CANCELLED';
    this._activeTurnId = null;
    this._consecutiveSpeechFrames = 0;

    const withinBudget = params.latencyMs <= this.config.bargeInBudgetMs;
    const clearCommand = createOutboundClearCommand({
      streamSid: this._streamSid,
      epoch: this._generationEpoch,
      reason: params.reason,
    });
    const bargeEvent: BargeInEvent = Object.freeze({
      callSid: this.callSid,
      streamSid: this._streamSid,
      previousEpoch,
      newEpoch: this._generationEpoch,
      detectedAtMs: params.detectedAtMs,
      cancelledAtMs: params.cancelledAtMs,
      latencyMs: Number(params.latencyMs.toFixed(3)),
      withinBudget,
      triggerRms: Number(params.triggerRms.toFixed(6)),
      reason: params.reason,
    });
    this._totalEventsCount += 1;
    if (withinBudget) {
      this._withinBudgetEventsCount += 1;
    }
    this._events.push(bargeEvent);
    if (this._events.length > MAX_RETAINED_BARGE_EVENTS) {
      this._events.shift();
    }
    return { clearCommand, event: bargeEvent };
  }

  private _recordFrameTelemetry(
    frame: MediaFrameEvent,
    rms: number,
    aboveThreshold: boolean,
    triggeredBargeIn: boolean,
  ): void {
    this._frameTelemetry.push({
      sequenceNumber: frame.sequenceNumber,
      timestampMs: frame.timestampMs,
      rms: Number(rms.toFixed(6)),
      threshold: this.config.vadEnergyThreshold,
      aboveThreshold,
      consecutiveSpeechFrames: this._consecutiveSpeechFrames,
      triggeredBargeIn,
    });
    if (this._frameTelemetry.length > 240) {
      this._frameTelemetry.shift();
    }
  }
}
