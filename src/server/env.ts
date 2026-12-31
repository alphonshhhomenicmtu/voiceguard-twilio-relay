import { AgentConfig, createAgentConfig } from '../core/config.js';
import { LlmAdapterConfig, loadLlmConfigFromEnv } from '../core/llmAdapter.js';

export interface ServerRuntimeConfig {
  readonly port: number;
  readonly host: string;
  readonly publicHostname: string;
  readonly publicProtocol: 'ws' | 'wss';
  readonly twilioAccountSid: string;
  readonly twilioAuthToken: string;
  readonly twilioPhoneNumber: string;
  readonly verifyTwilioSignature: boolean;
  readonly maxSessions: number;
  readonly wsHeartbeatIntervalMs: number;
  readonly verifiedCallerNumbers: readonly string[];
  readonly defaultCallerVerified: boolean;
  readonly adminApiToken: string;
  readonly dtmfVerificationPin: string;
  readonly corsAllowedOrigins: readonly string[];
  readonly llmConfig: LlmAdapterConfig;
  readonly agentConfig: AgentConfig;
}

function parseNumberEnv(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw === '') return fallback;
  return raw.toLowerCase() === 'true' || raw === '1';
}

function parseListEnv(raw: string | undefined): readonly string[] {
  if (!raw || !raw.trim()) return Object.freeze([]);
  return Object.freeze(
    raw
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item.length > 0),
  );
}

/**
 * Load VoiceGuard Relay server configuration from environment variables.
 * Secrets are kept strictly in memory and never serialized into logs or telemetry.
 */
export function loadServerEnv(env: NodeJS.ProcessEnv = process.env): ServerRuntimeConfig {
  const protocolRaw = (env['PUBLIC_PROTOCOL'] ?? 'wss').toLowerCase();
  const publicProtocol: 'ws' | 'wss' = protocolRaw === 'ws' ? 'ws' : 'wss';

  const port = Math.trunc(parseNumberEnv(env['PORT'], 8080));
  if (port < 0 || port > 65535) {
    throw new RangeError(`PORT must be an integer in [0, 65535], got ${port}`);
  }

  const maxSessions = Math.trunc(parseNumberEnv(env['MAX_SESSIONS'], 500));
  if (maxSessions < 1) {
    throw new RangeError(`MAX_SESSIONS must be >= 1, got ${maxSessions}`);
  }

  const wsHeartbeatIntervalMs = Math.trunc(parseNumberEnv(env['WS_HEARTBEAT_INTERVAL_MS'], 30000));
  if (wsHeartbeatIntervalMs < 0) {
    throw new RangeError(`WS_HEARTBEAT_INTERVAL_MS must be >= 0, got ${wsHeartbeatIntervalMs}`);
  }

  const verifiedCallerNumbers = parseListEnv(env['VERIFIED_CALLER_NUMBERS']);
  // Fail-closed by default: never auto-verify unknown callers unless explicitly opted in.
  const defaultCallerVerified = parseBoolEnv(env['DEFAULT_CALLER_VERIFIED'], false);

  const adminApiToken = (env['ADMIN_API_TOKEN'] ?? '').trim();
  const dtmfVerificationPin = (env['CALLER_VERIFICATION_PIN'] ?? '').trim();
  if (dtmfVerificationPin && !/^\d{4,12}$/.test(dtmfVerificationPin)) {
    throw new RangeError('CALLER_VERIFICATION_PIN must be 4-12 numeric digits when configured');
  }
  const corsAllowedOrigins = parseListEnv(env['CORS_ALLOWED_ORIGINS']);
  const llmConfig = loadLlmConfigFromEnv(env);

  const agentConfig = createAgentConfig({
    bargeInBudgetMs: parseNumberEnv(env['BARGE_IN_BUDGET_MS'], 500),
    vadEnergyThreshold: parseNumberEnv(env['VAD_ENERGY_THRESHOLD'], 0.045),
    vadConsecutiveFrames: Math.trunc(parseNumberEnv(env['VAD_CONSECUTIVE_FRAMES'], 3)),
    maxMonetaryAmount: parseNumberEnv(env['MAX_MONETARY_AMOUNT'], 250),
    maxToolCallsPerSession: Math.trunc(parseNumberEnv(env['MAX_TOOL_CALLS_PER_SESSION'], 20)),
  });

  return Object.freeze({
    port,
    host: env['HOST'] ?? '0.0.0.0',
    publicHostname: env['PUBLIC_HOSTNAME'] ?? 'localhost:8080',
    publicProtocol,
    twilioAccountSid: env['TWILIO_ACCOUNT_SID'] ?? '',
    twilioAuthToken: env['TWILIO_AUTH_TOKEN'] ?? '',
    twilioPhoneNumber: env['TWILIO_PHONE_NUMBER'] ?? '',
    verifyTwilioSignature: parseBoolEnv(env['VERIFY_TWILIO_SIGNATURE'], true),
    maxSessions,
    wsHeartbeatIntervalMs,
    verifiedCallerNumbers,
    defaultCallerVerified,
    adminApiToken,
    dtmfVerificationPin,
    corsAllowedOrigins,
    llmConfig,
    agentConfig,
  });
}
