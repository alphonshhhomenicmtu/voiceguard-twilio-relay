import http, { IncomingMessage, ServerResponse } from 'node:http';
import { AddressInfo } from 'node:net';
import {
  VoiceGuardRelaySession,
  buildConversationRelayTwiml,
  buildMediaStreamTwiml,
} from '../core/index.js';
import { ServerRuntimeConfig, loadServerEnv } from './env.js';
import { parseFormEncodedBody, verifyTwilioRequestSignature } from './twilioSignature.js';
import { attachTwilioWebSocketGateway } from './wsGateway.js';

export interface VoiceGuardServerHandle {
  readonly server: http.Server;
  readonly config: ServerRuntimeConfig;
  readonly sessions: Map<string, VoiceGuardRelaySession>;
  readonly start: () => Promise<{ host: string; port: number; baseUrl: string; wsBaseUrl: string }>;
  readonly close: () => Promise<void>;
}

const MAX_HTTP_BODY_BYTES = 128 * 1024;

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.byteLength;
      if (total > MAX_HTTP_BODY_BYTES) {
        reject(new Error('Request body exceeds 128KB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function reconstructHttpUrl(req: IncomingMessage, fallbackHost: string): string {
  const fwdProto = req.headers['x-forwarded-proto'];
  const proto = Array.isArray(fwdProto)
    ? fwdProto[0]
    : fwdProto ?? (fallbackHost.includes('localhost') || fallbackHost.startsWith('127.0.0.1') ? 'http' : 'https');
  const fwdHost = req.headers['x-forwarded-host'];
  const host = Array.isArray(fwdHost)
    ? fwdHost[0]
    : fwdHost ?? req.headers.host ?? fallbackHost;
  return `${proto}://${host}${req.url ?? '/'}`;
}

function sendJsonResponse(res: ServerResponse, status: number, body: unknown, cors = false): void {
  const payload = JSON.stringify(body, null, 2);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };
  if (cors) {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(status, headers);
  res.end(payload);
}

function resolvePublicWsHost(req: IncomingMessage, config: ServerRuntimeConfig): string {
  const fwdHost = req.headers['x-forwarded-host'];
  const reqHost = Array.isArray(fwdHost) ? fwdHost[0] : (fwdHost ?? req.headers.host);
  const configured = config.publicHostname.trim();
  const isDefaultLocal = !configured || configured === 'localhost:8080';
  if (isDefaultLocal && reqHost && reqHost.trim().length > 0) {
    return reqHost.trim();
  }
  return configured || (reqHost ?? `localhost:${config.port}`);
}

function sendXmlResponse(res: ServerResponse, status: number, xml: string): void {
  res.writeHead(status, {
    'Content-Type': 'text/xml; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(xml);
}

/**
 * Construct a production Twilio Voice + ConversationRelay + Media Streams HTTP/WS server.
 */
export function createVoiceGuardServer(
  overrides: Partial<ServerRuntimeConfig> = {},
): VoiceGuardServerHandle {
  const base = loadServerEnv();
  const config: ServerRuntimeConfig = Object.freeze({
    ...base,
    ...overrides,
    agentConfig: overrides.agentConfig ?? base.agentConfig,
  });

  const sessions = new Map<string, VoiceGuardRelaySession>();
  const gateway = attachTwilioWebSocketGateway({
    agentConfig: config.agentConfig,
    twilioAuthToken: config.twilioAuthToken,
    verifyTwilioSignature: config.verifyTwilioSignature,
    publicProtocol: config.publicProtocol,
    sessions,
  });

  const server = http.createServer(async (req, res) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
      const pathname = parsedUrl.pathname;

      if (method === 'GET' && pathname === '/') {
        const wsHost = resolvePublicWsHost(req, config);
        const httpProto = config.publicProtocol === 'wss' ? 'https' : 'http';
        sendJsonResponse(
          res,
          200,
          {
            service: 'voiceguard-twilio-relay',
            version: '1.0.0',
            status: 'ok',
            verifyTwilioSignature: config.verifyTwilioSignature,
            endpoints: {
              health: `${httpProto}://${wsHost}/health`,
              twimlConversationRelay: `POST ${httpProto}://${wsHost}/twiml/voice`,
              twimlMediaStreams: `POST ${httpProto}://${wsHost}/twiml/media-stream`,
              wsConversationRelay: `${config.publicProtocol}://${wsHost}/ws/conversation-relay`,
              wsMediaStreams: `${config.publicProtocol}://${wsHost}/ws/media-stream`,
              sessions: `${httpProto}://${wsHost}/api/sessions`,
            },
            interactiveConsole: 'https://alphonshhhomenicmtu.github.io/voiceguard-twilio-relay/',
            repository: 'https://github.com/alphonshhhomenicmtu/voiceguard-twilio-relay',
          },
          true,
        );
        return;
      }

      if (method === 'GET' && pathname === '/health') {
        sendJsonResponse(
          res,
          200,
          {
            status: 'ok',
            service: 'voiceguard-twilio-relay',
            activeSessions: sessions.size,
            verifyTwilioSignature: config.verifyTwilioSignature,
            bargeInBudgetMs: config.agentConfig.bargeInBudgetMs,
            maxMonetaryAmount: config.agentConfig.maxMonetaryAmount,
          },
          true,
        );
        return;
      }

      if (
        method === 'POST' &&
        (pathname === '/twiml/voice' ||
          pathname === '/twiml/conversation-relay' ||
          pathname === '/twiml/media-stream')
      ) {
        const rawBody = await readRequestBody(req);
        const contentType = req.headers['content-type'] ?? '';
        const formParams = contentType.toLowerCase().includes('application/x-www-form-urlencoded')
          ? parseFormEncodedBody(rawBody)
          : undefined;

        if (config.verifyTwilioSignature) {
          const fullUrl = reconstructHttpUrl(req, config.publicHostname);
          const check = verifyTwilioRequestSignature({
            authToken: config.twilioAuthToken,
            signatureHeader: req.headers['x-twilio-signature'],
            url: fullUrl,
            formParams,
            rawBody,
            contentType,
          });
          if (!check.valid) {
            sendJsonResponse(res, 403, {
              error: 'Twilio signature verification failed',
              reason: check.reason,
            });
            return;
          }
        }

        const wsHost = resolvePublicWsHost(req, config);
        const wsProto = config.publicProtocol;
        const callSidParam =
          typeof formParams?.['CallSid'] === 'string' ? formParams['CallSid'] : 'pending';

        if (pathname === '/twiml/media-stream') {
          const xml = buildMediaStreamTwiml({
            websocketUrl: `${wsProto}://${wsHost}/ws/media-stream`,
            track: 'inbound_track',
            parameters: {
              callSid: callSidParam,
              guardProfile: 'fail-closed-v1',
            },
          });
          sendXmlResponse(res, 200, xml);
          return;
        }

        const xml = buildConversationRelayTwiml({
          websocketUrl: `${wsProto}://${wsHost}/ws/conversation-relay`,
          welcomeGreeting:
            'Hello, you have reached VoiceGuard Relay support. How can I assist you today?',
          language: 'en-US',
          interruptible: true,
          dtmfDetection: true,
          parameters: {
            callSid: callSidParam,
            callerRole: 'verified_customer',
            callerVerified: 'true',
            policyProfile: 'fintech-strict-v1',
          },
        });
        sendXmlResponse(res, 200, xml);
        return;
      }

      if (method === 'GET' && pathname === '/api/sessions') {
        const summaries = Array.from(sessions.values()).map((s) => s.sessionSummary());
        sendJsonResponse(res, 200, { count: summaries.length, sessions: summaries }, true);
        return;
      }

      const receiptsMatch = pathname.match(/^\/api\/sessions\/([^/]+)\/(receipts|verify)$/);
      if (method === 'GET' && receiptsMatch) {
        const callSid = decodeURIComponent(receiptsMatch[1]);
        const action = receiptsMatch[2];
        const session = sessions.get(callSid);
        if (!session) {
          sendJsonResponse(res, 404, { error: `Session '${callSid}' not found` }, true);
          return;
        }
        if (action === 'verify') {
          sendJsonResponse(
            res,
            200,
            {
              callSid,
              headHash: session.ledger.headHash,
              verification: session.ledger.verifyChain(),
            },
            true,
          );
          return;
        }
        if (parsedUrl.searchParams.get('format') === 'jsonl') {
          res.writeHead(200, {
            'Content-Type': 'application/x-ndjson; charset=utf-8',
            'Cache-Control': 'no-store',
            'Access-Control-Allow-Origin': '*',
          });
          res.end(session.ledger.exportJsonl());
          return;
        }
        sendJsonResponse(res, 200, session.ledger.exportBundle(), true);
        return;
      }

      sendJsonResponse(res, 404, { error: 'Not Found', path: pathname });
    } catch (err) {
      sendJsonResponse(res, 500, {
        error: 'Internal Server Error',
        detail: (err as Error).message,
      });
    }
  });

  server.on('upgrade', gateway.handleUpgrade);

  const start = async (): Promise<{ host: string; port: number; baseUrl: string; wsBaseUrl: string }> => {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(config.port, config.host, () => {
        server.off('error', reject);
        resolve();
      });
    });
    const addr = server.address() as AddressInfo;
    const hostDisplay = addr.address === '0.0.0.0' || addr.address === '::' ? '127.0.0.1' : addr.address;
    return {
      host: hostDisplay,
      port: addr.port,
      baseUrl: `http://${hostDisplay}:${addr.port}`,
      wsBaseUrl: `ws://${hostDisplay}:${addr.port}`,
    };
  };

  const close = async (): Promise<void> => {
    await gateway.close();
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  };

  return { server, config, sessions, start, close };
}
