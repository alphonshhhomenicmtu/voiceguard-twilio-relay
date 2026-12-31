import type { ToolPolicy } from './firewall.js';
import type { InterpretedVoiceAction } from './relaySession.js';

export type LlmProviderKind = 'gemini' | 'openai' | 'mock' | 'none';

export interface LlmAdapterConfig {
  readonly provider: LlmProviderKind;
  readonly apiKey: string;
  readonly model: string;
  readonly baseUrl: string;
  readonly timeoutMs: number;
}

export interface LlmToolParameterSchema {
  readonly type: 'string' | 'integer' | 'number' | 'boolean';
  readonly description: string;
  readonly enum?: readonly (string | number | boolean)[];
}

export interface LlmToolDeclaration {
  readonly name: string;
  readonly description: string;
  readonly parameters: {
    readonly type: 'object';
    readonly properties: Readonly<Record<string, LlmToolParameterSchema>>;
    readonly required: readonly string[];
  };
}

export interface VoiceLlmRequest {
  /** PII-redacted transcript (raw caller PII is never sent to external LLM APIs). */
  readonly transcript: string;
  readonly callerRole: string;
  readonly callerVerified: boolean;
  readonly tools: readonly LlmToolDeclaration[];
}

export interface LlmProposal {
  readonly action: InterpretedVoiceAction | null;
  readonly spokenReply?: string;
  readonly provider: LlmProviderKind;
  readonly model: string;
  readonly latencyMs: number;
  readonly usedFallback: boolean;
  readonly fallbackReason?: string;
}

export interface VoiceLlmProvider {
  readonly provider: LlmProviderKind;
  readonly model: string;
  proposeAction(request: VoiceLlmRequest): Promise<LlmProposal>;
}

export const DEFAULT_GEMINI_MODEL = 'gemini-2.5-flash';
export const DEFAULT_GEMINI_BASE_URL = 'https://generativelanguage.googleapis.com/v1beta';
export const DEFAULT_OPENAI_MODEL = 'gpt-4o-mini';
export const DEFAULT_OPENAI_BASE_URL = 'https://api.openai.com/v1';
export const DEFAULT_LLM_TIMEOUT_MS = 4500;

const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 30000;
const MAX_SPOKEN_REPLY_CHARS = 1024;
const VALID_TOOL_NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const FORBIDDEN_ARG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SYSTEM_INSTRUCTION = [
  'You are VoiceGuard Relay, a concise, security-conscious Twilio voice support assistant.',
  'Only call registered tools when the caller clearly requests an eligible action.',
  'Never ask for or repeat raw SSNs, payment card numbers, CVVs, IBANs, or PINs.',
  'Keep spoken replies under 2 concise sentences suitable for live telephony TTS.',
].join(' ');

function mapParamType(
  expectedType: 'str' | 'int' | 'float' | 'bool',
): 'string' | 'integer' | 'number' | 'boolean' {
  switch (expectedType) {
    case 'str':
      return 'string';
    case 'int':
      return 'integer';
    case 'float':
      return 'number';
    case 'bool':
      return 'boolean';
  }
}

/**
 * Convert registered PolicyFirewall tool manifests into strict function-calling schemas
 * accepted by both Gemini REST (`functionDeclarations`) and OpenAI Chat Completions (`tools`).
 */
export function buildToolDeclarationsFromPolicies(
  policies: readonly ToolPolicy[],
): readonly LlmToolDeclaration[] {
  return Object.freeze(
    policies.map((policy) => {
      const properties: Record<string, LlmToolParameterSchema> = {};
      const required: string[] = [];
      for (const param of policy.params) {
        const schema: LlmToolParameterSchema = param.allowedValues
          ? {
              type: mapParamType(param.expectedType),
              description: `${param.name} (${param.expectedType})`,
              enum: [...param.allowedValues],
            }
          : {
              type: mapParamType(param.expectedType),
              description: `${param.name} (${param.expectedType})`,
            };
        properties[param.name] = schema;
        if (param.required !== false) {
          required.push(param.name);
        }
      }
      return Object.freeze({
        name: policy.toolName,
        description: policy.description || `Execute ${policy.toolName}`,
        parameters: Object.freeze({
          type: 'object' as const,
          properties: Object.freeze(properties),
          required: Object.freeze(required),
        }),
      });
    }),
  );
}

/**
 * Scrub API keys, Bearer tokens, and query-string keys from error strings so secrets
 * can never leak into logs, audit receipts, or outbound TTS replies.
 */
export function sanitizeLlmErrorMessage(
  message: string,
  secrets: readonly string[] = [],
): string {
  let clean = message;
  for (const secret of secrets) {
    if (secret && secret.length >= 4) {
      clean = clean.split(secret).join('[REDACTED_KEY]');
    }
  }
  clean = clean
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED_KEY]')
    .replace(/([?&](?:key|api_key|token)=)[^&\s]+/gi, '$1[REDACTED_KEY]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_KEY]')
    .replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_KEY]');
  return clean.slice(0, 200);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sanitizeArgsObject(rawArgs: unknown): Record<string, unknown> | null {
  if (rawArgs === undefined) {
    return {};
  }
  if (!isPlainRecord(rawArgs)) {
    return null;
  }
  const clean: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(rawArgs)) {
    if (FORBIDDEN_ARG_KEYS.has(key)) {
      return null;
    }
    clean[key] = val;
  }
  return clean;
}

/**
 * Validate and normalize a model-proposed function call before passing it to PolicyFirewall.
 * Note: unregistered tool names with valid identifier syntax are intentionally preserved so
 * PolicyFirewall.evaluate() audits and blocks them deterministically as UNKNOWN_TOOL.
 */
export function validateProposedToolCall(
  rawName: unknown,
  rawArgs: unknown,
  preview = 'LLM proposed tool call',
): InterpretedVoiceAction | null {
  if (typeof rawName !== 'string') {
    return null;
  }
  const toolName = rawName.trim();
  if (!VALID_TOOL_NAME_RE.test(toolName)) {
    return null;
  }
  let parsedArgs: unknown = rawArgs;
  if (typeof rawArgs === 'string') {
    const trimmed = rawArgs.trim();
    if (!trimmed) {
      parsedArgs = {};
    } else {
      try {
        parsedArgs = JSON.parse(trimmed) as unknown;
      } catch {
        return null;
      }
    }
  }
  const cleanArgs = sanitizeArgsObject(parsedArgs);
  if (cleanArgs === null) {
    return null;
  }
  return {
    toolName,
    arguments: cleanArgs,
    assistantPreview: preview,
  };
}

function normalizeSpokenReply(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim().replace(/\s+/g, ' ');
  if (!trimmed) return undefined;
  return trimmed.slice(0, MAX_SPOKEN_REPLY_CHARS);
}

function clampTimeoutMs(raw: string | undefined): number {
  if (!raw) return DEFAULT_LLM_TIMEOUT_MS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) return DEFAULT_LLM_TIMEOUT_MS;
  return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Math.trunc(parsed)));
}

function stripTrailingSlashes(url: string): string {
  return url.replace(/\/+$/, '');
}

/**
 * Resolve optional LLM adapter configuration from environment variables.
 * Defaults strictly to zero-key deterministic mode (`provider: 'none'`) whenever no API key
 * is configured or `VOICEGUARD_LLM_PROVIDER=none`.
 */
export function loadLlmConfigFromEnv(
  env: Readonly<Record<string, string | undefined>> = {},
): LlmAdapterConfig {
  const providerRaw = (env['VOICEGUARD_LLM_PROVIDER'] ?? 'auto').trim().toLowerCase();
  const geminiKey = (env['GEMINI_API_KEY'] ?? '').trim();
  const openaiKey = (env['OPENAI_API_KEY'] ?? '').trim();
  const modelOverride = (env['VOICEGUARD_LLM_MODEL'] ?? '').trim();
  const baseUrlOverride = (env['VOICEGUARD_LLM_BASE_URL'] ?? '').trim();
  const timeoutMs = clampTimeoutMs(env['VOICEGUARD_LLM_TIMEOUT_MS']);

  if (providerRaw === 'none' || providerRaw === 'off' || providerRaw === 'disabled') {
    return Object.freeze({
      provider: 'none',
      apiKey: '',
      model: '',
      baseUrl: '',
      timeoutMs,
    });
  }

  const useGemini =
    providerRaw === 'gemini' || (providerRaw === 'auto' && geminiKey.length > 0);
  if (useGemini && geminiKey.length > 0) {
    return Object.freeze({
      provider: 'gemini',
      apiKey: geminiKey,
      model: modelOverride || DEFAULT_GEMINI_MODEL,
      baseUrl: stripTrailingSlashes(baseUrlOverride || DEFAULT_GEMINI_BASE_URL),
      timeoutMs,
    });
  }

  const useOpenAi =
    providerRaw === 'openai' || (providerRaw === 'auto' && openaiKey.length > 0);
  if (useOpenAi && openaiKey.length > 0) {
    return Object.freeze({
      provider: 'openai',
      apiKey: openaiKey,
      model: modelOverride || DEFAULT_OPENAI_MODEL,
      baseUrl: stripTrailingSlashes(baseUrlOverride || DEFAULT_OPENAI_BASE_URL),
      timeoutMs,
    });
  }

  return Object.freeze({
    provider: 'none',
    apiKey: '',
    model: '',
    baseUrl: '',
    timeoutMs,
  });
}

function parseGeminiResponse(
  body: unknown,
): { action: InterpretedVoiceAction | null; spokenReply?: string; malformed?: boolean } {
  if (!isPlainRecord(body)) return { action: null, malformed: true };
  const candidates = body['candidates'];
  if (!Array.isArray(candidates) || candidates.length === 0) {
    return { action: null, malformed: true };
  }
  const first = candidates[0];
  if (!isPlainRecord(first) || !isPlainRecord(first['content'])) {
    return { action: null, malformed: true };
  }
  const parts = first['content']['parts'];
  if (!Array.isArray(parts) || parts.length === 0) {
    return { action: null, malformed: true };
  }

  const textChunks: string[] = [];
  for (const part of parts) {
    if (!isPlainRecord(part)) continue;
    if (part['functionCall'] !== undefined) {
      if (!isPlainRecord(part['functionCall'])) {
        return { action: null, malformed: true };
      }
      const action = validateProposedToolCall(
        part['functionCall']['name'],
        part['functionCall']['args'],
        'Gemini function call proposal',
      );
      if (!action) {
        return { action: null, malformed: true };
      }
      return { action };
    }
    if (typeof part['text'] === 'string') {
      textChunks.push(part['text']);
    }
  }

  const spokenReply = normalizeSpokenReply(textChunks.join(' '));
  if (!spokenReply) {
    return { action: null, malformed: true };
  }
  return { action: null, spokenReply };
}

function parseOpenAiResponse(
  body: unknown,
): { action: InterpretedVoiceAction | null; spokenReply?: string; malformed?: boolean } {
  if (!isPlainRecord(body)) return { action: null, malformed: true };
  const choices = body['choices'];
  if (!Array.isArray(choices) || choices.length === 0) {
    return { action: null, malformed: true };
  }
  const first = choices[0];
  if (!isPlainRecord(first) || !isPlainRecord(first['message'])) {
    return { action: null, malformed: true };
  }
  const message = first['message'];
  const toolCalls = message['tool_calls'];
  if (Array.isArray(toolCalls) && toolCalls.length > 0) {
    const firstCall = toolCalls[0];
    if (!isPlainRecord(firstCall) || !isPlainRecord(firstCall['function'])) {
      return { action: null, malformed: true };
    }
    const fn = firstCall['function'];
    const action = validateProposedToolCall(
      fn['name'],
      fn['arguments'],
      'OpenAI-compatible tool call proposal',
    );
    if (!action) {
      return { action: null, malformed: true };
    }
    return { action };
  }

  const spokenReply = normalizeSpokenReply(message['content']);
  if (!spokenReply) {
    return { action: null, malformed: true };
  }
  return { action: null, spokenReply };
}

/**
 * Native-fetch HTTP LLM function-calling adapter supporting both Gemini REST and
 * OpenAI-compatible Chat Completions endpoints with strict AbortController timeouts,
 * schema validation, secret-scrubbed errors, and automatic fallback signaling.
 */
export class HttpVoiceLlmAdapter implements VoiceLlmProvider {
  readonly provider: 'gemini' | 'openai';
  readonly model: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(config: LlmAdapterConfig, fetchImpl: typeof fetch = globalThis.fetch) {
    if (config.provider !== 'gemini' && config.provider !== 'openai') {
      throw new RangeError(`HttpVoiceLlmAdapter requires provider 'gemini' or 'openai'`);
    }
    if (!config.apiKey.trim()) {
      throw new RangeError('HttpVoiceLlmAdapter requires a non-empty API key');
    }
    this.provider = config.provider;
    this.model = config.model;
    this.apiKey = config.apiKey;
    this.baseUrl = stripTrailingSlashes(config.baseUrl);
    this.timeoutMs = config.timeoutMs;
    this.fetchImpl = fetchImpl;
  }

  /** Never serialize API credentials if inspected or converted to JSON. */
  toJSON(): Record<string, unknown> {
    return {
      provider: this.provider,
      model: this.model,
      timeoutMs: this.timeoutMs,
      configured: true,
    };
  }

  async proposeAction(request: VoiceLlmRequest): Promise<LlmProposal> {
    const startedMs = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const userPrompt = [
        `Caller role: ${request.callerRole}. Caller verified: ${String(request.callerVerified)}.`,
        `Redacted caller utterance: ${request.transcript}`,
      ].join('\n');

      let url: string;
      let headers: Record<string, string>;
      let body: Record<string, unknown>;

      if (this.provider === 'gemini') {
        url = `${this.baseUrl}/models/${encodeURIComponent(this.model)}:generateContent`;
        headers = {
          'Content-Type': 'application/json',
          'x-goog-api-key': this.apiKey,
        };
        body = {
          systemInstruction: {
            parts: [{ text: SYSTEM_INSTRUCTION }],
          },
          contents: [
            {
              role: 'user',
              parts: [{ text: userPrompt }],
            },
          ],
          tools:
            request.tools.length > 0
              ? [
                  {
                    functionDeclarations: request.tools.map((t) => ({
                      name: t.name,
                      description: t.description,
                      parameters: {
                        type: 'OBJECT',
                        properties: Object.fromEntries(
                          Object.entries(t.parameters.properties).map(([k, v]) => [
                            k,
                            {
                              type: v.type.toUpperCase(),
                              description: v.description,
                              ...(v.enum ? { enum: v.enum.map((item) => String(item)) } : {}),
                            },
                          ]),
                        ),
                        required: [...t.parameters.required],
                      },
                    })),
                  },
                ]
              : undefined,
          generationConfig: {
            temperature: 0,
            maxOutputTokens: 256,
          },
        };
      } else {
        url = `${this.baseUrl}/chat/completions`;
        headers = {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.apiKey}`,
        };
        body = {
          model: this.model,
          temperature: 0,
          max_tokens: 256,
          messages: [
            { role: 'system', content: SYSTEM_INSTRUCTION },
            { role: 'user', content: userPrompt },
          ],
          ...(request.tools.length > 0
            ? {
                tools: request.tools.map((t) => ({
                  type: 'function',
                  function: {
                    name: t.name,
                    description: t.description,
                    parameters: t.parameters,
                  },
                })),
                tool_choice: 'auto',
              }
            : {}),
        };
      }

      const response = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      const latencyMs = Math.max(0, Date.now() - startedMs);
      if (!response.ok) {
        return {
          action: null,
          provider: this.provider,
          model: this.model,
          latencyMs,
          usedFallback: true,
          fallbackReason: `LLM_HTTP_${response.status}`,
        };
      }

      let payload: unknown;
      try {
        payload = (await response.json()) as unknown;
      } catch {
        return {
          action: null,
          provider: this.provider,
          model: this.model,
          latencyMs,
          usedFallback: true,
          fallbackReason: 'LLM_MALFORMED_JSON',
        };
      }

      const parsed =
        this.provider === 'gemini' ? parseGeminiResponse(payload) : parseOpenAiResponse(payload);
      if (parsed.malformed) {
        return {
          action: null,
          provider: this.provider,
          model: this.model,
          latencyMs,
          usedFallback: true,
          fallbackReason: 'LLM_INVALID_SCHEMA',
        };
      }

      return {
        action: parsed.action,
        spokenReply: parsed.spokenReply,
        provider: this.provider,
        model: this.model,
        latencyMs,
        usedFallback: false,
      };
    } catch (err) {
      const latencyMs = Math.max(0, Date.now() - startedMs);
      const isAbort =
        err instanceof Error && (err.name === 'AbortError' || /abort/i.test(err.message));
      const rawReason = isAbort
        ? `LLM_TIMEOUT_${this.timeoutMs}MS`
        : `LLM_FETCH_ERROR: ${err instanceof Error ? err.message : String(err)}`;
      return {
        action: null,
        provider: this.provider,
        model: this.model,
        latencyMs,
        usedFallback: true,
        fallbackReason: sanitizeLlmErrorMessage(rawReason, [this.apiKey]),
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

/**
 * Create an optional LLM provider from config; returns null in zero-key deterministic mode.
 */
export function createVoiceLlmProvider(
  config: LlmAdapterConfig,
  fetchImpl: typeof fetch = globalThis.fetch,
): VoiceLlmProvider | null {
  if ((config.provider === 'gemini' || config.provider === 'openai') && config.apiKey.trim()) {
    return new HttpVoiceLlmAdapter(config, fetchImpl);
  }
  return null;
}
