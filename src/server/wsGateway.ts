import { IncomingMessage } from 'node:http';
import { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import {
  AgentConfig,
  VoiceGuardRelaySession,
  createConversationRelayInterruptEvent,
  createMediaFrameEvent,
  createStreamStartEvent,
  registerDefaultBankingPolicies,
  toTwilioClearPacket,
} from '../core/index.js';
import { verifyTwilioRequestSignature } from './twilioSignature.js';

export interface GatewayOptions {
  readonly agentConfig: AgentConfig;
  readonly twilioAuthToken: string;
  readonly verifyTwilioSignature: boolean;
  readonly publicProtocol: 'ws' | 'wss';
  readonly sessions: Map<string, VoiceGuardRelaySession>;
}

interface RelayConnectionState {
  session: VoiceGuardRelaySession | null;
  turnCounter: number;
  callerRole: string;
  callerVerified: boolean;
  clockMs: number;
}

function sendJson(ws: WebSocket, payload: Record<string, unknown>): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function reconstructUpgradeUrl(req: IncomingMessage, defaultProtocol: 'ws' | 'wss'): string {
  const forwardedProto = req.headers['x-forwarded-proto'];
  const protoHeader = Array.isArray(forwardedProto) ? forwardedProto[0] : forwardedProto;
  let scheme: string = defaultProtocol;
  if (protoHeader === 'https') scheme = 'wss';
  else if (protoHeader === 'http') scheme = 'ws';
  const host = req.headers['x-forwarded-host'] ?? req.headers.host ?? 'localhost';
  const hostStr = Array.isArray(host) ? host[0] : host;
  const path = req.url ?? '/';
  return `${scheme}://${hostStr}${path}`;
}

/**
 * Attach Twilio ConversationRelay (/ws/conversation-relay) and Media Streams (/ws/media-stream)
 * WebSocket servers to an HTTP server upgrade handler with optional X-Twilio-Signature checks.
 */
export function attachTwilioWebSocketGateway(options: GatewayOptions): {
  handleUpgrade: (req: IncomingMessage, socket: Duplex, head: Buffer) => void;
  close: () => Promise<void>;
} {
  const relayWss = new WebSocketServer({ noServer: true });
  const mediaWss = new WebSocketServer({ noServer: true });

  relayWss.on('connection', (ws: WebSocket) => {
    const state: RelayConnectionState = {
      session: null,
      turnCounter: 0,
      callerRole: 'verified_customer',
      callerVerified: true,
      clockMs: 0,
    };

    const ensureSession = (callSid: string, streamSid: string): VoiceGuardRelaySession => {
      let existing = options.sessions.get(callSid);
      if (!existing) {
        existing = new VoiceGuardRelaySession(callSid, streamSid, options.agentConfig);
        registerDefaultBankingPolicies(existing);
        existing.startSession(
          createStreamStartEvent({ callSid, streamSid, tracks: ['inbound'], sampleRateHz: 8000 }),
          0,
        );
        options.sessions.set(callSid, existing);
      }
      state.session = existing;
      return existing;
    };

    ws.on('message', (rawData) => {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(rawData.toString('utf8')) as Record<string, unknown>;
      } catch {
        sendJson(ws, { type: 'error', code: 'INVALID_JSON', message: 'Malformed WebSocket JSON frame' });
        return;
      }

      const msgType = typeof msg['type'] === 'string' ? msg['type'] : '';

      if (msgType === 'setup') {
        const callSid =
          typeof msg['callSid'] === 'string' && msg['callSid'].trim()
            ? msg['callSid'].trim()
            : `CA_RELAY_${Date.now()}`;
        const streamSid =
          typeof msg['sessionId'] === 'string' && msg['sessionId'].trim()
            ? msg['sessionId'].trim()
            : `MZ_RELAY_${Date.now()}`;

        const customParams =
          msg['customParameters'] && typeof msg['customParameters'] === 'object'
            ? (msg['customParameters'] as Record<string, unknown>)
            : {};

        if (typeof customParams['callerRole'] === 'string' && customParams['callerRole'].trim()) {
          state.callerRole = customParams['callerRole'].trim();
        }
        if (typeof customParams['callerVerified'] === 'string') {
          state.callerVerified = customParams['callerVerified'].toLowerCase() === 'true';
        } else if (typeof customParams['callerVerified'] === 'boolean') {
          state.callerVerified = customParams['callerVerified'];
        }

        const session = ensureSession(callSid, streamSid);
        session.beginAgentTurn('turn_welcome', 0);
        sendJson(ws, {
          type: 'session_ready',
          callSid: session.callSid,
          streamSid: session.streamSid,
          epoch: session.bargeIn.generationEpoch,
          auditHeadHash: session.ledger.headHash,
        });
        return;
      }

      if (msgType === 'prompt') {
        const transcript =
          typeof msg['voicePrompt'] === 'string'
            ? msg['voicePrompt']
            : typeof msg['transcript'] === 'string'
              ? msg['transcript']
              : '';
        const callSid =
          typeof msg['callSid'] === 'string' && msg['callSid'].trim()
            ? msg['callSid'].trim()
            : state.session?.callSid ?? `CA_RELAY_${Date.now()}`;
        const session = state.session ?? ensureSession(callSid, `MZ_${callSid}`);

        state.turnCounter += 1;
        state.clockMs += 250;
        const turnId = `turn_${String(state.turnCounter).padStart(3, '0')}`;

        const outcome = session.handleVoiceTurn({
          turnId,
          transcript,
          timestampMs: state.clockMs,
          callerRole: state.callerRole,
          callerVerified: state.callerVerified,
        });

        sendJson(ws, {
          type: 'text',
          token: outcome.agentReply,
          last: true,
          voiceguard: {
            turnId: outcome.turnId,
            epoch: outcome.epoch,
            redactedTranscript: outcome.redactedTranscript,
            piiRedactedCount: outcome.piiRedaction.matches.length,
            verdict: outcome.verdict,
            auditHeadHash: session.ledger.headHash,
          },
        });
        return;
      }

      if (msgType === 'interrupt') {
        if (!state.session) return;
        state.clockMs += 40;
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

        const { clearCommand, bargeEvent } = state.session.processRelayInterrupt(
          createConversationRelayInterruptEvent({
            callSid: state.session.callSid,
            utteranceUntilInterrupt: utterance,
            durationUntilInterruptMs: durationMs,
            timestampMs: state.clockMs,
          }),
          14,
        );

        if (clearCommand && bargeEvent) {
          sendJson(ws, {
            ...toTwilioClearPacket(clearCommand),
            voiceguard: {
              event: 'barge_in_cancelled',
              previousEpoch: bargeEvent.previousEpoch,
              newEpoch: bargeEvent.newEpoch,
              latencyMs: bargeEvent.latencyMs,
              withinBudget: bargeEvent.withinBudget,
              auditHeadHash: state.session.ledger.headHash,
            },
          });
        }
        return;
      }

      if (msgType === 'dtmf') {
        if (!state.session) return;
        const digit = typeof msg['digit'] === 'string' ? msg['digit'] : '';
        state.clockMs += 20;
        if (digit === '#') {
          state.callerVerified = true;
        }
        sendJson(ws, {
          type: 'text',
          token: digit === '#' ? 'Caller verification confirmed via DTMF.' : `Received keypad input ${digit}.`,
          last: true,
        });
      }
    });
  });

  mediaWss.on('connection', (ws: WebSocket) => {
    let session: VoiceGuardRelaySession | null = null;
    let streamSid = '';

    ws.on('message', (rawData) => {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(rawData.toString('utf8')) as Record<string, unknown>;
      } catch {
        return;
      }

      const eventName = typeof msg['event'] === 'string' ? msg['event'] : '';

      if (eventName === 'start') {
        const startObj =
          msg['start'] && typeof msg['start'] === 'object'
            ? (msg['start'] as Record<string, unknown>)
            : {};
        const callSid =
          typeof startObj['callSid'] === 'string' && startObj['callSid'].trim()
            ? startObj['callSid'].trim()
            : `CA_MEDIA_${Date.now()}`;
        streamSid =
          typeof startObj['streamSid'] === 'string' && startObj['streamSid'].trim()
            ? startObj['streamSid'].trim()
            : `MZ_MEDIA_${Date.now()}`;

        const existing = options.sessions.get(callSid);
        if (existing) {
          session = existing;
        } else {
          session = new VoiceGuardRelaySession(callSid, streamSid, options.agentConfig);
          registerDefaultBankingPolicies(session);
          session.startSession(
            createStreamStartEvent({ callSid, streamSid, tracks: ['inbound'], sampleRateHz: 8000 }),
            0,
          );
          options.sessions.set(callSid, session);
        }
        // Enter AGENT_SPEAKING on initial greeting so inbound caller speech can barge-in immediately
        session.beginAgentTurn('turn_greeting', 20);
        return;
      }

      if (eventName === 'media' && session) {
        const mediaObj =
          msg['media'] && typeof msg['media'] === 'object'
            ? (msg['media'] as Record<string, unknown>)
            : {};
        const seqNum = Number(msg['sequenceNumber'] ?? 0);
        const tsMs = Number(mediaObj['timestamp'] ?? 0);
        const payload = typeof mediaObj['payload'] === 'string' ? mediaObj['payload'] : '';
        const track = typeof mediaObj['track'] === 'string' ? mediaObj['track'] : 'inbound';
        const packetStreamSid =
          typeof msg['streamSid'] === 'string' && msg['streamSid'].trim()
            ? msg['streamSid'].trim()
            : streamSid;

        if (!Number.isSafeInteger(seqNum) || seqNum < 0 || !Number.isFinite(tsMs) || tsMs < 0) {
          return;
        }

        const { clearCommand, bargeEvent } = session.processInboundMedia(
          createMediaFrameEvent({
            streamSid: packetStreamSid,
            sequenceNumber: seqNum,
            timestampMs: tsMs,
            payloadB64: payload,
            track,
          }),
          18,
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
      }
    });
  });

  const handleUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer): void => {
    const pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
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
        socket.write(
          `HTTP/1.1 403 Forbidden\r\nX-VoiceGuard-Reject: ${check.reason}\r\nConnection: close\r\n\r\n`,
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
    await Promise.all([
      new Promise<void>((resolve) => relayWss.close(() => resolve())),
      new Promise<void>((resolve) => mediaWss.close(() => resolve())),
    ]);
  };

  return { handleUpgrade, close };
}
