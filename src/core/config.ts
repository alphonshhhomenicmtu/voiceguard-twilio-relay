import { canonicalJsonBytes, sha256Hex } from './crypto.js';

export const NON_SEMANTIC_CACHE_KEYS: ReadonlySet<string> = new Set([
  'batch_size',
  'device',
  'num_workers',
  'pin_memory',
  'timestamp',
  'wall_clock_ms',
  'worker_id',
]);

/**
 * Validate that an identifier is a non-empty exact string with no surrounding whitespace
 * and no ASCII control characters (0x00-0x1F or 0x7F).
 */
export function validateExactId(value: unknown, fieldName: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`${fieldName} must be a string, got ${typeof value}`);
  }
  if (value.length === 0 || value.trim() !== value) {
    throw new RangeError(`${fieldName} must be a non-empty string without leading or trailing whitespace`);
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      throw new RangeError(`${fieldName} contains forbidden control characters`);
    }
  }
  return value;
}

/**
 * Assert that a value is a finite real number (never boolean, NaN, or Infinity).
 */
export function assertFiniteNumber(value: unknown, fieldName: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new TypeError(`${fieldName} must be a finite number`);
  }
  return value;
}

/**
 * Assert that a value is a safe integer (never boolean or float).
 */
export function assertSafeInteger(value: unknown, fieldName: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
    throw new TypeError(`${fieldName} must be a safe integer`);
  }
  return value;
}

/**
 * Compute a deterministic SHA-256 cache key over semantic parameters only,
 * stripping non-semantic execution knobs such as batch_size or device.
 */
export function computeSemanticCacheKey(
  namespace: string,
  semanticParams: Readonly<Record<string, unknown>>,
): string {
  const cleanNs = validateExactId(namespace, 'namespace');
  const filtered: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(semanticParams)) {
    if (NON_SEMANTIC_CACHE_KEYS.has(key) || value === undefined) {
      continue;
    }
    filtered[key] = value;
  }
  return sha256Hex(canonicalJsonBytes({ namespace: cleanNs, params: filtered }));
}

export interface AgentConfig {
  readonly seed: number;
  readonly sampleRateHz: number;
  readonly frameDurationMs: number;
  readonly bargeInBudgetMs: number;
  readonly vadEnergyThreshold: number;
  readonly vadConsecutiveFrames: number;
  readonly maxToolCallsPerSession: number;
  readonly maxPolicyAstNodes: number;
  readonly maxPolicyAstDepth: number;
  readonly maxPayloadBytes: number;
  readonly defaultCurrency: string;
  readonly maxMonetaryAmount: number;
}

export const DEFAULT_AGENT_CONFIG: AgentConfig = Object.freeze({
  seed: 42,
  sampleRateHz: 8000,
  frameDurationMs: 20,
  bargeInBudgetMs: 500,
  vadEnergyThreshold: 0.045,
  vadConsecutiveFrames: 3,
  maxToolCallsPerSession: 20,
  maxPolicyAstNodes: 64,
  maxPolicyAstDepth: 8,
  maxPayloadBytes: 16384,
  defaultCurrency: 'USD',
  maxMonetaryAmount: 250,
});

export function createAgentConfig(overrides: Partial<AgentConfig> = {}): AgentConfig {
  const cfg: AgentConfig = {
    ...DEFAULT_AGENT_CONFIG,
    ...overrides,
  };

  assertSafeInteger(cfg.seed, 'seed');
  assertSafeInteger(cfg.sampleRateHz, 'sampleRateHz');
  if (cfg.sampleRateHz <= 0) {
    throw new RangeError('sampleRateHz must be positive');
  }
  assertSafeInteger(cfg.frameDurationMs, 'frameDurationMs');
  if (cfg.frameDurationMs <= 0) {
    throw new RangeError('frameDurationMs must be positive');
  }
  assertFiniteNumber(cfg.bargeInBudgetMs, 'bargeInBudgetMs');
  if (cfg.bargeInBudgetMs <= 0) {
    throw new RangeError('bargeInBudgetMs must be positive');
  }
  assertFiniteNumber(cfg.vadEnergyThreshold, 'vadEnergyThreshold');
  if (cfg.vadEnergyThreshold <= 0 || cfg.vadEnergyThreshold > 1) {
    throw new RangeError('vadEnergyThreshold must be in (0, 1]');
  }
  assertSafeInteger(cfg.vadConsecutiveFrames, 'vadConsecutiveFrames');
  if (cfg.vadConsecutiveFrames <= 0) {
    throw new RangeError('vadConsecutiveFrames must be positive');
  }
  assertSafeInteger(cfg.maxToolCallsPerSession, 'maxToolCallsPerSession');
  if (cfg.maxToolCallsPerSession <= 0) {
    throw new RangeError('maxToolCallsPerSession must be positive');
  }
  assertSafeInteger(cfg.maxPolicyAstNodes, 'maxPolicyAstNodes');
  assertSafeInteger(cfg.maxPolicyAstDepth, 'maxPolicyAstDepth');
  if (cfg.maxPolicyAstNodes <= 0 || cfg.maxPolicyAstDepth <= 0) {
    throw new RangeError('AST limits must be positive');
  }
  assertSafeInteger(cfg.maxPayloadBytes, 'maxPayloadBytes');
  if (cfg.maxPayloadBytes <= 0) {
    throw new RangeError('maxPayloadBytes must be positive');
  }
  assertFiniteNumber(cfg.maxMonetaryAmount, 'maxMonetaryAmount');
  if (cfg.maxMonetaryAmount < 0) {
    throw new RangeError('maxMonetaryAmount must be non-negative');
  }
  validateExactId(cfg.defaultCurrency, 'defaultCurrency');

  return Object.freeze(cfg);
}

export function semanticConfigFingerprint(config: AgentConfig): string {
  return computeSemanticCacheKey('agent_config', {
    seed: config.seed,
    sample_rate_hz: config.sampleRateHz,
    frame_duration_ms: config.frameDurationMs,
    barge_in_budget_ms: config.bargeInBudgetMs,
    vad_energy_threshold: config.vadEnergyThreshold,
    vad_consecutive_frames: config.vadConsecutiveFrames,
    max_tool_calls_per_session: config.maxToolCallsPerSession,
    max_policy_ast_nodes: config.maxPolicyAstNodes,
    max_policy_ast_depth: config.maxPolicyAstDepth,
    max_payload_bytes: config.maxPayloadBytes,
    default_currency: config.defaultCurrency,
    max_monetary_amount: config.maxMonetaryAmount,
  });
}
