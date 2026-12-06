import { AgentConfig, createAgentConfig } from '../core/config.js';

export interface ServerRuntimeConfig {
  readonly port: number;
  readonly host: string;
  readonly publicHostname: string;
  readonly publicProtocol: 'ws' | 'wss';
  readonly twilioAccountSid: string;
  readonly twilioAuthToken: string;
  readonly twilioPhoneNumber: string;
  readonly verifyTwilioSignature: boolean;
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

/**
 * Load VoiceGuard Relay server configuration from environment variables.
 * Secrets are kept strictly in memory and never serialized into logs or telemetry.
 */
export function loadServerEnv(env: NodeJS.ProcessEnv = process.env): ServerRuntimeConfig {
  const protocolRaw = (env['PUBLIC_PROTOCOL'] ?? 'wss').toLowerCase();
  const publicProtocol: 'ws' | 'wss' = protocolRaw === 'ws' ? 'ws' : 'wss';

  const agentConfig = createAgentConfig({
    bargeInBudgetMs: parseNumberEnv(env['BARGE_IN_BUDGET_MS'], 500),
    vadEnergyThreshold: parseNumberEnv(env['VAD_ENERGY_THRESHOLD'], 0.045),
    vadConsecutiveFrames: Math.trunc(parseNumberEnv(env['VAD_CONSECUTIVE_FRAMES'], 3)),
    maxMonetaryAmount: parseNumberEnv(env['MAX_MONETARY_AMOUNT'], 250),
    maxToolCallsPerSession: Math.trunc(parseNumberEnv(env['MAX_TOOL_CALLS_PER_SESSION'], 20)),
  });

  return Object.freeze({
    port: Math.trunc(parseNumberEnv(env['PORT'], 8080)),
    host: env['HOST'] ?? '0.0.0.0',
    publicHostname: env['PUBLIC_HOSTNAME'] ?? 'localhost:8080',
    publicProtocol,
    twilioAccountSid: env['TWILIO_ACCOUNT_SID'] ?? '',
    twilioAuthToken: env['TWILIO_AUTH_TOKEN'] ?? '',
    twilioPhoneNumber: env['TWILIO_PHONE_NUMBER'] ?? '',
    verifyTwilioSignature: parseBoolEnv(env['VERIFY_TWILIO_SIGNATURE'], true),
    agentConfig,
  });
}
