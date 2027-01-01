import { timingSafeEqual } from 'node:crypto';
import { IncomingMessage } from 'node:http';
import { performance } from 'node:perf_hooks';
import { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import {
  AgentConfig,
  VoiceGuardRelaySession,
  VoiceLlmProvider,
  createConversationRelayInterruptEvent,
  createMediaFrameEvent,
  createStreamStartEvent,
  registerDefaultBankingPolicies,
  toConversationRelayTextPacket,
  toTwilioClearPacket,
  validateExactId,
} from '../core/index.js';
import { extractFirstForwardedHeader, verifyTwilioRequestSignature } from './twilioSignature.js';

export interface GatewayOptions {
  readonly agentConfig: AgentConfig;
  readonly twilioAuthToken: string;
  readonly verifyTwilioSignature: boolean;
  readonly publicProtocol: 'ws' | 'wss';
  readonly maxSessions?: number;
  readonly wsHeartbeatIntervalMs?: number;
  readonly dtmfVerificationPin?: string;
  readonly llmProvider?: VoiceLlmProvider | null;
  readonly sessions: Map<string, VoiceGuardRelaySession>;
}

interface RelayConnectionState {
  session: VoiceGuardRelaySession | null;
  setupCompleted: boolean;
  callerRole: string;
  callerVerified: boolean;
  pendingPromptBuffer: string;
  dtmfCount: number;
  dtmfPinBuffer: string;
  failedPinAttempts: number;
}

interface AliveWebSocket extends WebSocket {
  isAlive?: boolean;
}

const MAX_WS_PAYLOAD_BYTES = 64 * 1024;
const MAX_PARTIAL_PROMPT_CHARS = 4096;
const MAX_DTMF_EVENTS_PER_CONN = 16;
const MAX_DTMF_PIN_BUFFER_LEN = 12;
const MAX_FAILED_PIN_ATTEMPTS = 3;
const WS_CLOSE_DRAIN_TIMEOUT_MS = 1000;
const VALID_DTMF_DIGIT_RE = /^[0-9*#A-D]$/;

function timingSafePinMatch(expected: string, submitted: string): boolean {
  if (!expected || !submitted) return false;
  const bufA = Buffer.from(expected, 'utf8');
  const bufB = Buffer.from(submitted, 'utf8');
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function sendJson(ws: WebSocket, payload: Record<string, unknown>): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function sanitizeHeaderToken(raw: string): string {
  return raw.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 64) || 'REJECTED';
}

function tryNormalizeId(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  try {
    return validateExactId(trimmed, 'id');
  } catch {
    return fallback;
  }
}

function evictOldestSessionsIfNeeded(
  sessions: Map<string, VoiceGuardRelaySession>,
  maxSessions: number,
  activeCallRefs: ReadonlyMap<string, number>,
  protectedCallSid?: string,
): void {
  if (sessions.size < maxSessions) return;
  const entries = Array.from(sessions.entries())
    .filter(([sid]) => sid !== protectedCallSid)
    .sort((a, b) => {
      // Evict idle/closed sessions before active open connections; break ties by LRU activity.
      const aActive = (activeCallRefs.get(a[0]) ?? 0) > 0 ? 1 : 0;
      const bActive = (activeCallRefs.get(b[0]) ?? 0) > 0 ? 1 : 0;
      if (aActive !== bActive) return aActive - bActive;
      return a[1].lastActivityAtMs - b[1].lastActivityAtMs;
    });
  while (sessions.size >= maxSessions && entries.length > 0) {
    const oldest = entries.shift();
    if (oldest) {
      sessions.delete(oldest[0]);
    }
  }
}

function reconstructUpgradeUrl(req: IncomingMessage, defaultProtocol: 'ws' | 'wss'): string {
  const protoHeader = extractFirstForwardedHeader(req.headers['x-forwarded-proto'])?.toLowerCase();
  let scheme: string = defaultProtocol;
  if (protoHeader === 'https') scheme = 'wss';
  else if (protoHeader === 'http') scheme = 'ws';
  const hostStr =
    extractFirstForwardedHeader(req.headers['x-forwarded-host']) ??
    extractFirstForwardedHeader(req.headers.host) ??
    'localhost';
  const path = req.url ?? '/';
  return `${scheme}://${hostStr}${path}`;
}

/**
 * Attach Twilio ConversationRelay (/ws/conversation-relay) and Media Streams (/ws/media-stream)
 * WebSocket servers to an HTTP server upgrade handler with optional X-Twilio-Signature checks,
 * bounded payload & session limits, streaming partial prompt buffering, stream rebind on
 * reconnect, real dispatch latency measurement, and ping/pong keepalive.
 */
export function attachTwilioWebSocketGateway(options: GatewayOptions): {
  handleUpgrade: (req: IncomingMessage, socket: Duplex, head: Buffer) => void;
  close: () => Promise<void>;
} {
  const maxSessions = Math.max(1, options.maxSessions ?? 500);
  const heartbeatIntervalMs = Math.max(0, options.wsHeartbeatIntervalMs ?? 30000);
  const configuredDtmfPin =
    typeof options.dtmfVerificationPin === 'string' && /^\d{4,12}$/.test(options.dtmfVerificationPin.trim())
      ? options.dtmfVerificationPin.trim()
      : '';
  const activeCallRefs = new Map<string, number>();
  let fallbackIdSeq = 0;

  const nextFallbackId = (prefix: string): string => {
    fallbackIdSeq += 1;
    return `${prefix}_${Date.now()}_${fallbackIdSeq}`;
  };

  const trackActiveCall = (callSid: string, delta: 1 | -1): void => {
    const next = (activeCallRefs.get(callSid) ?? 0) + delta;
    if (next <= 0) {
      activeCallRefs.delete(callSid);
    } else {
      activeCallRefs.set(callSid, next);
    }
  };

  const relayWss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD_BYTES });
  const mediaWss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD_BYTES });

  const trackHeartbeat = (ws: AliveWebSocket): void => {
    ws.isAlive = true;
    ws.on('pong', () => {
      ws.isAlive = true;
    });
    ws.on('error', () => {
      // Prevent unhandled socket 'error' events from terminating the Node server process.
    });
  };

  let heartbeatTimer: NodeJS.Timeout | null = null;
  if (heartbeatIntervalMs > 0) {
    heartbeatTimer = setInterval(() => {
      for (const wss of [relayWss, mediaWss]) {
        for (const client of wss.clients) {
          const sock = client as AliveWebSocket;
          if (sock.isAlive === false) {
            sock.terminate();
            continue;
          }
          sock.isAlive = false;
          if (sock.readyState === WebSocket.OPEN) {
            sock.ping();
          }
        }
      }
    }, heartbeatIntervalMs);
    heartbeatTimer.unref();
  }

  const getOrCreateOrRebindSession = (
    callSid: string,
    streamSid: string,
  ): { session: VoiceGuardRelaySession; reconnected: boolean } => {
    const existing = options.sessions.get(callSid);
    if (existing) {
      let reconnected = false;
      if (existing.streamSid !== streamSid) {
        existing.rebindStream(streamSid);
        reconnected = true;
      } else {
        existing.touchActivity();
      }
      return { session: existing, reconnected };
    }

    evictOldestSessionsIfNeeded(options.sessions, maxSessions, activeCallRefs, callSid);
    const created = new VoiceGuardRelaySession(
      callSid,
      streamSid,
      options.agentConfig,
      options.llmProvider ?? null,
    );
    registerDefaultBankingPolicies(created);
    created.startSession(
      createStreamStartEvent({ callSid, streamSid, tracks: ['inbound'], sampleRateHz: 8000 }),
      0,
    );
    options.sessions.set(callSid, created);
    return { session: created, reconnected: false };
  };

  relayWss.on('connection', (ws: WebSocket) => {
    trackHeartbeat(ws as AliveWebSocket);

    // Fail-closed defaults until explicitly authorized via signed setup parameters or verified DTMF PIN
    const state: RelayConnectionState = {
      session: null,
      setupCompleted: false,
      callerRole: 'guest',
      callerVerified: false,
      pendingPromptBuffer: '',
      dtmfCount: 0,
      dtmfPinBuffer: '',
      failedPinAttempts: 0,
    };
    let boundCallSid: string | null = null;
    const bindConnectionCall = (callSid: string): void => {
      if (boundCallSid === callSid) return;
      if (boundCallSid) trackActiveCall(boundCallSid, -1);
      boundCallSid = callSid;
      trackActiveCall(callSid, 1);
    };
    ws.once('close', () => {
      state.pendingPromptBuffer = '';
      state.dtmfPinBuffer = '';
      if (boundCallSid) {
        trackActiveCall(boundCallSid, -1);
        boundCallSid = null;
      }
    });

    ws.on('message', (rawData) => {
      const receivedAtPerfMs = performance.now();
      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(rawData.toString('utf8')) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          // Strict ConversationRelay compliance: never emit non-spec outbound type:"error" frames
          state.session?.recordRelayError('INVALID_FRAME', 'WebSocket frame must be a JSON object');
          return;
        }
        msg = parsed as Record<string, unknown>;
      } catch {
        state.session?.recordRelayError('INVALID_JSON', 'Malformed WebSocket JSON frame');
        return;
      }

      try {
        const msgType = typeof msg['type'] === 'string' ? msg['type'] : '';

        if (msgType === 'setup') {
          if (state.setupCompleted) {
            state.session?.recordRelayError(
              'DUPLICATE_SETUP',
              'Rejected duplicate ConversationRelay setup frame on initialized connection',
            );
            return;
          }

          const callSid = tryNormalizeId(msg['callSid'], nextFallbackId('CA_RELAY'));
          const streamSid = tryNormalizeId(msg['sessionId'], nextFallbackId('MZ_RELAY'));

          const customParams =
            msg['customParameters'] &&
            typeof msg['customParameters'] === 'object' &&
            !Array.isArray(msg['customParameters'])
              ? (msg['customParameters'] as Record<string, unknown>)
              : {};

          const roleCandidate = tryNormalizeId(customParams['callerRole'], '');
          if (roleCandidate) {
            state.callerRole = roleCandidate;
          }
          if (typeof customParams['callerVerified'] === 'string') {
            state.callerVerified = customParams['callerVerified'].toLowerCase() === 'true';
          } else if (typeof customParams['callerVerified'] === 'boolean') {
            state.callerVerified = customParams['callerVerified'];
          }

          const { session, reconnected } = getOrCreateOrRebindSession(callSid, streamSid);
          state.session = session;
          state.setupCompleted = true;
          bindConnectionCall(session.callSid);
          state.pendingPromptBuffer = '';
          state.dtmfPinBuffer = '';

          const ts = session.advanceClockMs(0);
          session.beginAgentTurn(reconnected ? session.nextTurnId() : 'turn_welcome', ts);
          // Strict Twilio ConversationRelay compliance: do NOT send non-spec `session_ready` on `setup`.
          // Twilio renders welcomeGreeting from <ConversationRelay> TwiML and sends `prompt`/`interrupt`/`dtmf`.
          return;
        }

        if (msgType === 'prompt') {
          const chunk =
            typeof msg['voicePrompt'] === 'string'
              ? msg['voicePrompt']
              : typeof msg['transcript'] === 'string'
                ? msg['transcript']
                : '';
          const isLast = msg['last'] !== false;

          // Buffer streaming partial ConversationRelay prompts until Twilio sends last: true
          if (!isLast) {
            const combined = state.pendingPromptBuffer
              ? `${state.pendingPromptBuffer} ${chunk}`.trim()
              : chunk;
            state.pendingPromptBuffer = combined.slice(0, MAX_PARTIAL_PROMPT_CHARS);
            return;
          }

          const transcript = state.pendingPromptBuffer
            ? `${state.pendingPromptBuffer} ${chunk}`.trim().slice(0, MAX_PARTIAL_PROMPT_CHARS)
            : chunk.slice(0, MAX_PARTIAL_PROMPT_CHARS);
          state.pendingPromptBuffer = '';

          const callSid = tryNormalizeId(
            msg['callSid'],
            state.session?.callSid ?? nextFallbackId('CA_RELAY'),
          );
          const session =
            state.session ?? getOrCreateOrRebindSession(callSid, `MZ_${callSid}`).session;
          state.session = session;
          bindConnectionCall(session.callSid);

          const turnId = session.nextTurnId();
          const ts = session.advanceClockMs(250);

          if (!session.hasLlmProvider()) {
            const outcome = session.handleVoiceTurn({
              turnId,
              transcript,
              timestampMs: ts,
              callerRole: state.callerRole,
              callerVerified: state.callerVerified,
            });

            // Strict Twilio ConversationRelay outbound `text` packet (zero custom top-level keys)
            sendJson(
              ws,
              toConversationRelayTextPacket(outcome.agentReply, true) as unknown as Record<
                string,
                unknown
              >,
            );
            return;
          }

          const epochAtDispatch = session.bargeIn.generationEpoch;
          void session
            .handleVoiceTurnAsync({
              turnId,
              transcript,
              timestampMs: ts,
              callerRole: state.callerRole,
              callerVerified: state.callerVerified,
            })
            .then((outcome) => {
              if (session.bargeIn.generationEpoch === outcome.epoch) {
                sendJson(
                  ws,
                  toConversationRelayTextPacket(outcome.agentReply, true) as unknown as Record<
                    string,
                    unknown
                  >,
                );
              }
            })
            .catch((err) => {
              session.recordRelayError(
                'RELAY_LLM_ERROR',
                err instanceof Error ? err.message : 'Unexpected async LLM error',
              );
              // Fence stale pre-barge-in errors so they never speak over a caller's new turn.
              if (session.bargeIn.generationEpoch === epochAtDispatch) {
                sendJson(
                  ws,
                  toConversationRelayTextPacket(
                    'Unable to process that request safely. Please try again.',
                    true,
                  ) as unknown as Record<string, unknown>,
                );
              }
            });
          return;
        }

        if (msgType === 'interrupt') {
          state.pendingPromptBuffer = '';
          if (!state.session) return;
          const ts = state.session.advanceClockMs(40);
          const utterance =
            typeof msg['utteranceUntilInterrupt'] === 'string'
              ? msg['utteranceUntilInterrupt']
              : '';
          const durationMs =
            typeof msg['durationUntilInterruptMs'] === 'number' &&
            Number.isFinite(msg['durationUntilInterruptMs']) &&
            msg['durationUntilInterruptMs'] >= 0
              ? msg['durationUntilInterruptMs']
              : 0;

          const measuredDispatchMs = Math.max(
            0.1,
            Number((performance.now() - receivedAtPerfMs).toFixed(3)),
          );
          state.session.processRelayInterrupt(
            createConversationRelayInterruptEvent({
              callSid: state.session.callSid,
              utteranceUntilInterrupt: utterance,
              durationUntilInterruptMs: durationMs,
              timestampMs: ts,
            }),
            measuredDispatchMs,
          );
          // Strict Twilio ConversationRelay compliance: Twilio already halted TTS before sending `interrupt`.
          // Advance monotonic epoch, fence stale turns/tools, audit receipt, and NEVER emit Media Streams `clear`.
          return;
        }

        if (msgType === 'dtmf') {
          if (!state.session) return;
          const digit = typeof msg['digit'] === 'string' ? msg['digit'].trim() : '';
          if (!VALID_DTMF_DIGIT_RE.test(digit)) {
            state.session.recordRelayError(
              'INVALID_DTMF',
              'DTMF digit must be a single character in [0-9*#A-D]',
            );
            return;
          }
          if (state.dtmfCount >= MAX_DTMF_EVENTS_PER_CONN) {
            state.session.recordRelayError('DTMF_RATE_LIMIT', 'Exceeded per-connection DTMF rate limit');
            return;
          }
          state.dtmfCount += 1;
          const ts = state.session.advanceClockMs(20);

          if (digit === '*') {
            state.dtmfPinBuffer = '';
            state.session.recordDtmfEvent({
              digit,
              callerVerified: state.callerVerified,
              timestampMs: ts,
            });
            return;
          }

          if (digit === '#') {
            const submittedPin = state.dtmfPinBuffer;
            state.dtmfPinBuffer = '';
            const pinValid =
              Boolean(configuredDtmfPin) &&
              state.failedPinAttempts < MAX_FAILED_PIN_ATTEMPTS &&
              timingSafePinMatch(configuredDtmfPin, submittedPin);

            if (pinValid) {
              state.callerVerified = true;
              if (state.callerRole === 'guest') {
                state.callerRole = 'verified_customer';
              }
            } else {
              state.failedPinAttempts += 1;
            }

            state.session.recordDtmfEvent({
              digit,
              callerVerified: state.callerVerified,
              timestampMs: ts,
            });
            sendJson(
              ws,
              toConversationRelayTextPacket(
                pinValid
                  ? 'Caller verification confirmed via DTMF PIN.'
                  : 'Verification failed. Caller identity could not be confirmed.',
                true,
              ) as unknown as Record<string, unknown>,
            );
            return;
          }

          if (/^[0-9]$/.test(digit) && state.dtmfPinBuffer.length < MAX_DTMF_PIN_BUFFER_LEN) {
            state.dtmfPinBuffer += digit;
          }
          state.session.recordDtmfEvent({
            digit,
            callerVerified: state.callerVerified,
            timestampMs: ts,
          });
          return;
        }

        if (msgType === 'error') {
          if (state.session) {
            const desc =
              typeof msg['description'] === 'string'
                ? msg['description']
                : typeof msg['message'] === 'string'
                  ? msg['message']
                  : 'Twilio ConversationRelay client error';
            state.session.recordRelayError('TWILIO_RELAY_ERROR', desc);
          }
          return;
        }

        state.session?.recordRelayError(
          'UNKNOWN_MESSAGE_TYPE',
          `Ignored unsupported ConversationRelay message type '${sanitizeHeaderToken(msgType || 'missing')}'`,
        );
      } catch (err) {
        state.session?.recordRelayError(
          'RELAY_PROCESSING_ERROR',
          err instanceof Error ? err.message : 'Unexpected ConversationRelay error',
        );
        sendJson(
          ws,
          toConversationRelayTextPacket(
            'Unable to process that request safely. Please try again.',
            true,
          ) as unknown as Record<string, unknown>,
        );
      }
    });
  });

  mediaWss.on('connection', (ws: WebSocket) => {
    trackHeartbeat(ws as AliveWebSocket);

    let session: VoiceGuardRelaySession | null = null;
    let streamSid = '';
    let boundMediaCallSid: string | null = null;

    ws.once('close', () => {
      if (boundMediaCallSid) {
        trackActiveCall(boundMediaCallSid, -1);
        boundMediaCallSid = null;
      }
    });

    ws.on('message', (rawData) => {
      const receivedAtPerfMs = performance.now();
      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(rawData.toString('utf8')) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return;
        }
        msg = parsed as Record<string, unknown>;
      } catch {
        return;
      }

      try {
        const eventName = typeof msg['event'] === 'string' ? msg['event'] : '';

        if (eventName === 'start') {
          const startObj =
            msg['start'] && typeof msg['start'] === 'object' && !Array.isArray(msg['start'])
              ? (msg['start'] as Record<string, unknown>)
              : {};
          const callSid = tryNormalizeId(startObj['callSid'], nextFallbackId('CA_MEDIA'));
          streamSid = tryNormalizeId(startObj['streamSid'], nextFallbackId('MZ_MEDIA'));

          const resolved = getOrCreateOrRebindSession(callSid, streamSid);
          session = resolved.session;
          if (boundMediaCallSid !== session.callSid) {
            if (boundMediaCallSid) trackActiveCall(boundMediaCallSid, -1);
            boundMediaCallSid = session.callSid;
            trackActiveCall(session.callSid, 1);
          }
          const ts = session.advanceClockMs(20);
          // Enter AGENT_SPEAKING on initial greeting so inbound caller speech can barge-in immediately
          session.beginAgentTurn(
            resolved.reconnected ? session.nextTurnId() : 'turn_greeting',
            ts,
          );
          return;
        }

        if (eventName === 'media' && session) {
          const mediaObj =
            msg['media'] && typeof msg['media'] === 'object' && !Array.isArray(msg['media'])
              ? (msg['media'] as Record<string, unknown>)
              : {};
          const seqNum = Number(msg['sequenceNumber'] ?? 0);
          const tsMs = Number(mediaObj['timestamp'] ?? 0);
          const payload = typeof mediaObj['payload'] === 'string' ? mediaObj['payload'] : '';
          const track = typeof mediaObj['track'] === 'string' ? mediaObj['track'] : 'inbound';
          const packetStreamSid = tryNormalizeId(msg['streamSid'], streamSid);

          if (
            !packetStreamSid ||
            !Number.isSafeInteger(seqNum) ||
            seqNum < 0 ||
            !Number.isFinite(tsMs) ||
            tsMs < 0
          ) {
            return;
          }

          const measuredDispatchMs = Math.max(0.1, Number((performance.now() - receivedAtPerfMs).toFixed(3)));
          const { clearCommand, bargeEvent } = session.processInboundMedia(
            createMediaFrameEvent({
              streamSid: packetStreamSid,
              sequenceNumber: seqNum,
              timestampMs: tsMs,
              payloadB64: payload,
              track,
            }),
            measuredDispatchMs,
          );

          if (clearCommand && bargeEvent) {
            sendJson(ws, {
              ...toTwilioClearPacket(clearCommand),
            });
          }
          return;
        }

        if (eventName === 'stop' && session) {
          session.bargeIn.finishAgentResponse(session.bargeIn.generationEpoch);
          session.touchActivity();
        }
      } catch {
        // Fail closed without crashing the media gateway on malformed packets
      }
    });
  });

  const handleUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer): void => {
    let pathname: string;
    try {
      pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    if (pathname !== '/ws/conversation-relay' && pathname !== '/ws/media-stream') {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    if (options.verifyTwilioSignature) {
      const upgradeUrl = reconstructUpgradeUrl(req, options.publicProtocol);
      const check = verifyTwilioRequestSignature({
        authToken: options.twilioAuthToken,
        signatureHeader: req.headers['x-twilio-signature'],
        url: upgradeUrl,
      });
      if (!check.valid) {
        const safeReason = sanitizeHeaderToken(check.reason);
        socket.write(
          `HTTP/1.1 403 Forbidden\r\nX-VoiceGuard-Reject: ${safeReason}\r\nConnection: close\r\n\r\n`,
        );
        socket.destroy();
        return;
      }
    }

    const targetWss = pathname === '/ws/conversation-relay' ? relayWss : mediaWss;
    targetWss.handleUpgrade(req, socket, head, (ws) => {
      targetWss.emit('connection', ws, req);
    });
  };

  const close = async (): Promise<void> => {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }

    const activeSockets: WebSocket[] = [];
    for (const wss of [relayWss, mediaWss]) {
      for (const client of wss.clients) {
        activeSockets.push(client);
      }
    }

    if (activeSockets.length > 0) {
      const waitClosed = Promise.all(
        activeSockets.map(
          (client) =>
            new Promise<void>((resolveSocket) => {
              if (client.readyState === WebSocket.CLOSED) {
                resolveSocket();
                return;
              }
              client.once('close', () => resolveSocket());
              try {
                client.close(1001, 'Server shutting down');
              } catch {
                client.terminate();
                resolveSocket();
              }
            }),
        ),
      );

      let drainTimer: NodeJS.Timeout | null = null;
      await Promise.race([
        waitClosed,
        new Promise<void>((resolveTimeout) => {
          drainTimer = setTimeout(() => {
            for (const client of activeSockets) {
              if (client.readyState !== WebSocket.CLOSED) {
                client.terminate();
              }
            }
            resolveTimeout();
          }, WS_CLOSE_DRAIN_TIMEOUT_MS);
          drainTimer.unref();
        }),
      ]);
      if (drainTimer) {
        clearTimeout(drainTimer);
      }
    }

    await Promise.all([
      new Promise<void>((resolve) => relayWss.close(() => resolve())),
      new Promise<void>((resolve) => mediaWss.close(() => resolve())),
    ]);
  };

  return { handleUpgrade, close };
}
