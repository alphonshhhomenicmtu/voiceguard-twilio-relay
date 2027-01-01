import { timingSafeEqual } from 'node:crypto';
import http, { IncomingMessage, ServerResponse } from 'node:http';
import { AddressInfo } from 'node:net';
import {
  VoiceGuardRelaySession,
  VoiceLlmProvider,
  buildConversationRelayTwiml,
  buildMediaStreamTwiml,
  createVoiceLlmProvider,
} from '../core/index.js';
import { ServerRuntimeConfig, loadServerEnv } from './env.js';
import {
  extractFirstForwardedHeader,
  parseFormEncodedBody,
  verifyTwilioRequestSignature,
} from './twilioSignature.js';
import { attachTwilioWebSocketGateway } from './wsGateway.js';

export interface VoiceGuardServerHandle {
  readonly server: http.Server;
  readonly config: ServerRuntimeConfig;
  readonly sessions: Map<string, VoiceGuardRelaySession>;
  readonly start: () => Promise<{ host: string; port: number; baseUrl: string; wsBaseUrl: string }>;
  readonly close: () => Promise<void>;
}

const MAX_HTTP_BODY_BYTES = 128 * 1024;

class PayloadTooLargeError extends Error {
  constructor() {
    super('Request body exceeds 128KB limit');
    this.name = 'PayloadTooLargeError';
  }
}

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > MAX_HTTP_BODY_BYTES) {
        req.pause();
        fail(new PayloadTooLargeError());
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('aborted', () => fail(new Error('Request aborted by client')));
    req.on('error', (err) => fail(err));
  });
}

function reconstructHttpUrl(req: IncomingMessage, fallbackHost: string): string {
  const fwdProtoRaw = extractFirstForwardedHeader(req.headers['x-forwarded-proto'])?.toLowerCase();
  const proto =
    fwdProtoRaw === 'https' || fwdProtoRaw === 'http'
      ? fwdProtoRaw
      : fallbackHost.includes('localhost') || fallbackHost.startsWith('127.0.0.1')
        ? 'http'
        : 'https';
  const fwdHost = extractFirstForwardedHeader(req.headers['x-forwarded-host']);
  const reqHost = extractFirstForwardedHeader(req.headers.host);
  const host = fwdHost ?? reqHost ?? fallbackHost;
  return `${proto}://${host}${req.url ?? '/'}`;
}

function timingSafeTokenEquals(expected: string, candidate: string): boolean {
  if (!expected || !candidate) return false;
  const bufA = Buffer.from(expected, 'utf8');
  const bufB = Buffer.from(candidate, 'utf8');
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function readSingleExactHeader(header: string | string[] | undefined): string | null {
  if (header === undefined) return null;
  if (Array.isArray(header)) {
    if (header.length !== 1) return null;
    return typeof header[0] === 'string' ? header[0].trim() : null;
  }
  return typeof header === 'string' ? header.trim() : null;
}

function isAuthorizedAuditApiRequest(req: IncomingMessage, expectedToken: string): boolean {
  if (!expectedToken) {
    return false;
  }
  const rawAuthHeader = req.headers['authorization'];
  const rawTokenHeader = req.headers['x-voiceguard-token'];
  if (Array.isArray(rawAuthHeader) && rawAuthHeader.length > 1) {
    return false;
  }
  if (Array.isArray(rawTokenHeader) && rawTokenHeader.length > 1) {
    return false;
  }
  const authHeader = readSingleExactHeader(rawAuthHeader);
  let candidate = '';
  if (authHeader && /^Bearer\s+/i.test(authHeader)) {
    candidate = authHeader.replace(/^Bearer\s+/i, '').trim();
  } else {
    candidate = readSingleExactHeader(rawTokenHeader) ?? '';
  }
  return timingSafeTokenEquals(expectedToken, candidate);
}

function resolveRestrictedCorsOrigin(
  req: IncomingMessage,
  allowedOrigins: readonly string[],
): string | null {
  if (allowedOrigins.length === 0) return null;
  const origin = extractFirstForwardedHeader(req.headers['origin'])?.trim();
  if (!origin) return null;
  return allowedOrigins.includes(origin) ? origin : null;
}

function sendJsonResponse(
  res: ServerResponse,
  status: number,
  body: unknown,
  corsOrigin?: string | null,
  extraHeaders?: Record<string, string>,
): void {
  if (res.writableEnded || res.destroyed) return;
  const payload = JSON.stringify(body, null, 2);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  };
  if (corsOrigin) {
    headers['Access-Control-Allow-Origin'] = corsOrigin;
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] =
      'Content-Type, Authorization, X-VoiceGuard-Token, X-Twilio-Signature';
    if (corsOrigin !== '*') {
      headers['Vary'] = 'Origin';
    }
  }
  res.writeHead(status, headers);
  res.end(payload);
}

function resolvePublicWsHost(req: IncomingMessage, config: ServerRuntimeConfig): string {
  const fwdHost = extractFirstForwardedHeader(req.headers['x-forwarded-host']);
  const reqHost = fwdHost ?? extractFirstForwardedHeader(req.headers.host);
  const configured = config.publicHostname.trim();
  const isDefaultLocal = !configured || configured === 'localhost:8080';
  if (isDefaultLocal && reqHost && reqHost.length > 0) {
    return reqHost;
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
  overrides: Partial<ServerRuntimeConfig> & { llmProvider?: VoiceLlmProvider | null } = {},
): VoiceGuardServerHandle {
  const base = loadServerEnv();
  const { llmProvider: injectedLlmProvider, ...configOverrides } = overrides;
  const config: ServerRuntimeConfig = Object.freeze({
    ...base,
    ...configOverrides,
    llmConfig: configOverrides.llmConfig ?? base.llmConfig,
    agentConfig: configOverrides.agentConfig ?? base.agentConfig,
  });

  const llmProvider =
    injectedLlmProvider !== undefined
      ? injectedLlmProvider
      : createVoiceLlmProvider(config.llmConfig);

  const startedAtMs = Date.now();
  const sessions = new Map<string, VoiceGuardRelaySession>();
  const gateway = attachTwilioWebSocketGateway({
    agentConfig: config.agentConfig,
    twilioAuthToken: config.twilioAuthToken,
    verifyTwilioSignature: config.verifyTwilioSignature,
    publicProtocol: config.publicProtocol,
    maxSessions: config.maxSessions,
    wsHeartbeatIntervalMs: config.wsHeartbeatIntervalMs,
    dtmfVerificationPin: config.dtmfVerificationPin,
    llmProvider,
    sessions,
  });

  const server = http.createServer(async (req, res) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(req.url ?? '/', 'http://localhost');
      } catch {
        sendJsonResponse(res, 400, { error: 'Malformed request URL' });
        return;
      }
      const pathname = parsedUrl.pathname;

      if (method === 'OPTIONS') {
        const isPublicInfoRoute = pathname === '/' || pathname === '/health';
        const allowedOrigin = isPublicInfoRoute
          ? '*'
          : resolveRestrictedCorsOrigin(req, config.corsAllowedOrigins);
        const preflightHeaders: Record<string, string> = {
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers':
            'Content-Type, Authorization, X-VoiceGuard-Token, X-Twilio-Signature',
          'Access-Control-Max-Age': '600',
        };
        if (allowedOrigin) {
          preflightHeaders['Access-Control-Allow-Origin'] = allowedOrigin;
          if (allowedOrigin !== '*') {
            preflightHeaders['Vary'] = 'Origin';
          }
        }
        res.writeHead(204, preflightHeaders);
        res.end();
        return;
      }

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
            llmProvider: llmProvider ? llmProvider.provider : 'deterministic-zero-key',
            llmModel: llmProvider ? llmProvider.model : 'deterministic-router-v1',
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
          '*',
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
            maxSessions: config.maxSessions,
            uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
            verifyTwilioSignature: config.verifyTwilioSignature,
            llmConfigured: llmProvider !== null,
            llmProvider: llmProvider ? llmProvider.provider : 'none',
            bargeInBudgetMs: config.agentConfig.bargeInBudgetMs,
            maxMonetaryAmount: config.agentConfig.maxMonetaryAmount,
          },
          '*',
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

        const fromCaller = typeof formParams?.['From'] === 'string' ? formParams['From'].trim() : '';
        const isCallerVerified =
          config.verifiedCallerNumbers.length > 0
            ? config.verifiedCallerNumbers.includes(fromCaller)
            : config.defaultCallerVerified;
        const assignedRole = isCallerVerified ? 'verified_customer' : 'guest';

        const xml = buildConversationRelayTwiml({
          websocketUrl: `${wsProto}://${wsHost}/ws/conversation-relay`,
          welcomeGreeting: isCallerVerified
            ? 'Hello, you have reached VoiceGuard Relay support. How can I assist you today?'
            : 'Hello, you have reached VoiceGuard Relay support. Enter your verification PIN followed by pound to verify your identity, or tell me how I can help.',
          language: 'en-US',
          interruptible: true,
          dtmfDetection: true,
          parameters: {
            callSid: callSidParam,
            callerRole: assignedRole,
            callerVerified: String(isCallerVerified),
            policyProfile: 'fintech-strict-v1',
          },
        });
        sendXmlResponse(res, 200, xml);
        return;
      }

      const isAuditApiRoute =
        pathname === '/api/sessions' || /^\/api\/sessions\/[^/]+\/(receipts|verify)$/.test(pathname);
      if (isAuditApiRoute) {
        const restrictedOrigin = resolveRestrictedCorsOrigin(req, config.corsAllowedOrigins);
        if (!isAuthorizedAuditApiRequest(req, config.adminApiToken)) {
          sendJsonResponse(
            res,
            401,
            {
              error: 'Unauthorized',
              detail: 'Valid Bearer token (ADMIN_API_TOKEN) is required for audit session APIs',
            },
            restrictedOrigin,
            { 'WWW-Authenticate': 'Bearer realm="voiceguard-audit"' },
          );
          return;
        }

        if (method === 'GET' && pathname === '/api/sessions') {
          const summaries = Array.from(sessions.values()).map((s) => s.sessionSummary());
          sendJsonResponse(res, 200, { count: summaries.length, sessions: summaries }, restrictedOrigin);
          return;
        }

        const receiptsMatch = pathname.match(/^\/api\/sessions\/([^/]+)\/(receipts|verify)$/);
        if (method === 'GET' && receiptsMatch) {
          let callSid: string;
          try {
            callSid = decodeURIComponent(receiptsMatch[1]);
          } catch {
            sendJsonResponse(res, 400, { error: 'Malformed percent-encoded CallSid' }, restrictedOrigin);
            return;
          }
          const action = receiptsMatch[2];
          const session = sessions.get(callSid);
          if (!session) {
            sendJsonResponse(res, 404, { error: `Session '${callSid}' not found` }, restrictedOrigin);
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
              restrictedOrigin,
            );
            return;
          }
          if (parsedUrl.searchParams.get('format') === 'jsonl') {
            const jsonlHeaders: Record<string, string> = {
              'Content-Type': 'application/x-ndjson; charset=utf-8',
              'Cache-Control': 'no-store',
              'X-Content-Type-Options': 'nosniff',
            };
            if (restrictedOrigin) {
              jsonlHeaders['Access-Control-Allow-Origin'] = restrictedOrigin;
              jsonlHeaders['Vary'] = 'Origin';
            }
            res.writeHead(200, jsonlHeaders);
            res.end(session.ledger.exportJsonl());
            return;
          }
          sendJsonResponse(res, 200, session.ledger.exportBundle(), restrictedOrigin);
          return;
        }
      }

      sendJsonResponse(res, 404, { error: 'Not Found', path: pathname });
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJsonResponse(res, 413, {
          error: 'Payload Too Large',
          detail: err.message,
        });
        return;
      }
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

  let closingPromise: Promise<void> | null = null;
  const close = (): Promise<void> => {
    if (closingPromise) {
      return closingPromise;
    }
    closingPromise = (async () => {
      await gateway.close();
      if (!server.listening) {
        return;
      }
      await new Promise<void>((resolve, reject) => {
        const forceTimer = setTimeout(() => {
          server.closeAllConnections?.();
        }, 1500);
        forceTimer.unref();
        server.close((err) => {
          clearTimeout(forceTimer);
          if (err && (err as NodeJS.ErrnoException).code !== 'ERR_SERVER_NOT_RUNNING') {
            reject(err);
            return;
          }
          resolve();
        });
        server.closeIdleConnections?.();
      });
    })();
    return closingPromise;
  };

  return { server, config, sessions, start, close };
}
