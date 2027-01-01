import { assertFiniteNumber, assertSafeInteger, validateExactId } from './config.js';

export interface StreamStartEvent {
  readonly callSid: string;
  readonly streamSid: string;
  readonly tracks: readonly string[];
  readonly sampleRateHz: number;
}

export interface MediaFrameEvent {
  readonly streamSid: string;
  readonly sequenceNumber: number;
  readonly timestampMs: number;
  readonly payloadB64: string;
  readonly track: string;
}

export interface ConversationRelaySetupEvent {
  readonly type: 'setup';
  readonly sessionId: string;
  readonly callSid: string;
  readonly from: string;
  readonly to: string;
  readonly customParameters: Readonly<Record<string, string>>;
}

export interface ConversationRelayPromptEvent {
  readonly callSid: string;
  readonly turnId: string;
  readonly transcript: string;
  readonly confidence: number;
  readonly isFinal: boolean;
  readonly timestampMs: number;
}

export interface ConversationRelayInterruptEvent {
  readonly callSid: string;
  readonly utteranceUntilInterrupt: string;
  readonly durationUntilInterruptMs: number;
  readonly timestampMs: number;
}

export interface OutboundClearCommand {
  readonly streamSid: string;
  readonly epoch: number;
  readonly reason: string;
}

export interface OutboundTTSChunk {
  readonly streamSid: string;
  readonly turnId: string;
  readonly epoch: number;
  readonly sequenceNumber: number;
  readonly textDelta: string;
  readonly audioB64?: string;
}

export interface TwilioClearPacket {
  readonly event: 'clear';
  readonly streamSid: string;
}

export interface ConversationRelayTextPacket {
  readonly type: 'text';
  readonly token: string;
  readonly last: boolean;
}

export const CONVERSATION_RELAY_OUTBOUND_TYPES = Object.freeze([
  'text',
  'play',
  'sendDigits',
  'language',
  'end',
] as const);

const ALLOWED_CONVERSATION_RELAY_TYPE_SET = new Set<string>(CONVERSATION_RELAY_OUTBOUND_TYPES);
const ALLOWED_CONVERSATION_RELAY_TEXT_KEYS = new Set<string>([
  'type',
  'token',
  'last',
  'interruptible',
  'lang',
  'preemptible',
]);

/**
 * Construct a strictly spec-compliant Twilio ConversationRelay outbound `text` packet
 * (zero non-standard top-level metadata fields).
 */
export function toConversationRelayTextPacket(
  token: string,
  last = true,
): ConversationRelayTextPacket {
  return {
    type: 'text',
    token,
    last,
  };
}

/**
 * Validate that an outbound server->Twilio ConversationRelay JSON frame conforms strictly
 * to Twilio's ConversationRelay WebSocket message specification.
 */
export function isValidConversationRelayOutboundPacket(
  packet: Readonly<Record<string, unknown>>,
): boolean {
  if (typeof packet['type'] !== 'string' || !ALLOWED_CONVERSATION_RELAY_TYPE_SET.has(packet['type'])) {
    return false;
  }
  if ('event' in packet || 'voiceguard' in packet) {
    return false;
  }
  if (packet['type'] === 'text') {
    if (typeof packet['token'] !== 'string' || typeof packet['last'] !== 'boolean') {
      return false;
    }
    for (const key of Object.keys(packet)) {
      if (!ALLOWED_CONVERSATION_RELAY_TEXT_KEYS.has(key)) {
        return false;
      }
    }
  }
  return true;
}

export function createStreamStartEvent(input: {
  callSid: string;
  streamSid: string;
  tracks?: readonly string[];
  sampleRateHz?: number;
}): StreamStartEvent {
  const callSid = validateExactId(input.callSid, 'callSid');
  const streamSid = validateExactId(input.streamSid, 'streamSid');
  const sampleRateHz = assertSafeInteger(input.sampleRateHz ?? 8000, 'sampleRateHz');
  if (sampleRateHz <= 0) {
    throw new RangeError('sampleRateHz must be positive');
  }
  const tracks = Object.freeze([...(input.tracks ?? ['inbound'])]);
  return Object.freeze({ callSid, streamSid, tracks, sampleRateHz });
}

export function createMediaFrameEvent(input: {
  streamSid: string;
  sequenceNumber: number;
  timestampMs: number;
  payloadB64: string;
  track?: string;
}): MediaFrameEvent {
  const streamSid = validateExactId(input.streamSid, 'streamSid');
  const sequenceNumber = assertSafeInteger(input.sequenceNumber, 'sequenceNumber');
  if (sequenceNumber < 0) {
    throw new RangeError('sequenceNumber must be non-negative');
  }
  const timestampMs = assertFiniteNumber(input.timestampMs, 'timestampMs');
  if (timestampMs < 0) {
    throw new RangeError('timestampMs must be non-negative');
  }
  return Object.freeze({
    streamSid,
    sequenceNumber,
    timestampMs,
    payloadB64: input.payloadB64,
    track: input.track ?? 'inbound',
  });
}

export function createConversationRelayPromptEvent(input: {
  callSid: string;
  turnId: string;
  transcript: string;
  confidence: number;
  isFinal: boolean;
  timestampMs: number;
}): ConversationRelayPromptEvent {
  const callSid = validateExactId(input.callSid, 'callSid');
  const turnId = validateExactId(input.turnId, 'turnId');
  const confidence = assertFiniteNumber(input.confidence, 'confidence');
  if (confidence < 0 || confidence > 1) {
    throw new RangeError('confidence must be in [0, 1]');
  }
  const timestampMs = assertFiniteNumber(input.timestampMs, 'timestampMs');
  if (timestampMs < 0) {
    throw new RangeError('timestampMs must be non-negative');
  }
  if (typeof input.isFinal !== 'boolean') {
    throw new TypeError('isFinal must be a boolean');
  }
  return Object.freeze({
    callSid,
    turnId,
    transcript: input.transcript,
    confidence,
    isFinal: input.isFinal,
    timestampMs,
  });
}

export function createConversationRelayInterruptEvent(input: {
  callSid: string;
  utteranceUntilInterrupt: string;
  durationUntilInterruptMs: number;
  timestampMs: number;
}): ConversationRelayInterruptEvent {
  const callSid = validateExactId(input.callSid, 'callSid');
  const durationUntilInterruptMs = assertFiniteNumber(
    input.durationUntilInterruptMs,
    'durationUntilInterruptMs',
  );
  if (durationUntilInterruptMs < 0) {
    throw new RangeError('durationUntilInterruptMs must be non-negative');
  }
  const timestampMs = assertFiniteNumber(input.timestampMs, 'timestampMs');
  if (timestampMs < 0) {
    throw new RangeError('timestampMs must be non-negative');
  }
  return Object.freeze({
    callSid,
    utteranceUntilInterrupt: input.utteranceUntilInterrupt,
    durationUntilInterruptMs,
    timestampMs,
  });
}

export function createOutboundClearCommand(input: OutboundClearCommand): OutboundClearCommand {
  const streamSid = validateExactId(input.streamSid, 'streamSid');
  const epoch = assertSafeInteger(input.epoch, 'epoch');
  if (epoch < 0) {
    throw new RangeError('epoch must be non-negative');
  }
  const reason = validateExactId(input.reason, 'reason');
  return Object.freeze({ streamSid, epoch, reason });
}

export function toTwilioClearPacket(cmd: OutboundClearCommand): TwilioClearPacket {
  return {
    event: 'clear',
    streamSid: cmd.streamSid,
  };
}

export function createOutboundTTSChunk(input: OutboundTTSChunk): OutboundTTSChunk {
  const streamSid = validateExactId(input.streamSid, 'streamSid');
  const turnId = validateExactId(input.turnId, 'turnId');
  const epoch = assertSafeInteger(input.epoch, 'epoch');
  const sequenceNumber = assertSafeInteger(input.sequenceNumber, 'sequenceNumber');
  if (epoch < 0 || sequenceNumber < 0) {
    throw new RangeError('epoch and sequenceNumber must be non-negative');
  }
  return Object.freeze({
    streamSid,
    turnId,
    epoch,
    sequenceNumber,
    textDelta: input.textDelta,
    audioB64: input.audioB64 ?? '',
  });
}

export function escapeXmlAttr(value: string): string {
  // Strip XML 1.0 illegal control characters & non-characters so Twilio never rejects TwiML (Error 12100).
  const sanitized = value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '');
  return sanitized
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r/g, '&#xD;')
    .replace(/\n/g, '&#xA;')
    .replace(/\t/g, '&#x9;');
}

export interface ConversationRelayTwimlOptions {
  readonly websocketUrl: string;
  readonly welcomeGreeting?: string;
  readonly language?: string;
  readonly voice?: string;
  readonly dtmfDetection?: boolean;
  readonly interruptible?: boolean;
  readonly parameters?: Readonly<Record<string, string>>;
}

/**
 * Render standards-compliant Twilio TwiML for <Connect><ConversationRelay>.
 */
export function buildConversationRelayTwiml(options: ConversationRelayTwimlOptions): string {
  const greeting =
    options.welcomeGreeting ??
    'Hello, you have reached VoiceGuard Relay support. How can I assist you today?';
  const language = options.language ?? 'en-US';
  const interruptible = options.interruptible ?? true;
  const dtmfDetection = options.dtmfDetection ?? true;

  const attrs = [
    `url="${escapeXmlAttr(options.websocketUrl)}"`,
    `welcomeGreeting="${escapeXmlAttr(greeting)}"`,
    `language="${escapeXmlAttr(language)}"`,
    `interruptible="${interruptible ? 'true' : 'false'}"`,
    `dtmfDetection="${dtmfDetection ? 'true' : 'false'}"`,
  ];
  if (options.voice) {
    attrs.push(`voice="${escapeXmlAttr(options.voice)}"`);
  }

  const paramEntries = Object.entries(options.parameters ?? {});
  if (paramEntries.length === 0) {
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<Response>',
      '  <Connect>',
      `    <ConversationRelay ${attrs.join(' ')} />`,
      '  </Connect>',
      '</Response>',
    ].join('\n');
  }

  const paramLines = paramEntries.map(
    ([name, value]) =>
      `      <Parameter name="${escapeXmlAttr(name)}" value="${escapeXmlAttr(value)}" />`,
  );

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Response>',
    '  <Connect>',
    `    <ConversationRelay ${attrs.join(' ')}>`,
    ...paramLines,
    '    </ConversationRelay>',
    '  </Connect>',
    '</Response>',
  ].join('\n');
}

export interface MediaStreamTwimlOptions {
  readonly websocketUrl: string;
  readonly track?: 'inbound_track' | 'outbound_track' | 'both_tracks';
  readonly parameters?: Readonly<Record<string, string>>;
}

/**
 * Render standards-compliant Twilio TwiML for <Connect><Stream>.
 */
export function buildMediaStreamTwiml(options: MediaStreamTwimlOptions): string {
  const track = options.track ?? 'inbound_track';
  const paramEntries = Object.entries(options.parameters ?? {});
  const streamAttrs = `url="${escapeXmlAttr(options.websocketUrl)}" track="${escapeXmlAttr(track)}"`;

  if (paramEntries.length === 0) {
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<Response>',
      '  <Connect>',
      `    <Stream ${streamAttrs} />`,
      '  </Connect>',
      '</Response>',
    ].join('\n');
  }

  const paramLines = paramEntries.map(
    ([name, value]) =>
      `      <Parameter name="${escapeXmlAttr(name)}" value="${escapeXmlAttr(value)}" />`,
  );

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Response>',
    '  <Connect>',
    `    <Stream ${streamAttrs}>`,
    ...paramLines,
    '    </Stream>',
    '  </Connect>',
    '</Response>',
  ].join('\n');
}
