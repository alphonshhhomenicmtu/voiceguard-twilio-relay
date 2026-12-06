import {
  AgentConfig,
  assertFiniteNumber,
  assertSafeInteger,
  computeSemanticCacheKey,
  validateExactId,
} from './config.js';
import { canonicalPayloadByteLength } from './crypto.js';
import { PolicyEvaluationError, SafePolicyExpressionEvaluator } from './policyExpr.js';

export type Decision = 'ALLOW' | 'DENY';

export type ParamType = 'str' | 'int' | 'float' | 'bool';

export interface ParamSpec {
  readonly name: string;
  readonly expectedType: ParamType;
  readonly required?: boolean;
  readonly minValue?: number;
  readonly maxValue?: number;
  readonly maxLength?: number;
  readonly allowedValues?: readonly (string | number | boolean)[];
}

export interface ToolPolicy {
  readonly toolName: string;
  readonly description?: string;
  readonly allowedRoles: readonly string[];
  readonly params: readonly ParamSpec[];
  readonly conditionExpr?: string;
  readonly maxCallsPerSession?: number;
  readonly requiresVerifiedCaller?: boolean;
  readonly maxAmount?: number;
}

export interface ToolCallRequest {
  readonly toolCallId: string;
  readonly callSid: string;
  readonly turnId: string;
  readonly toolName: string;
  readonly arguments: Readonly<Record<string, unknown>>;
  readonly callerRole: string;
  readonly callerVerified: boolean;
  readonly epoch: number;
  readonly sourceTranscript?: string;
}

export interface GuardrailVerdict {
  readonly toolCallId: string;
  readonly toolName: string;
  readonly decision: Decision;
  readonly reasonCode: string;
  readonly detail: string;
  readonly policyHash: string;
  readonly threatClass?: string;
}

export interface VoiceInjectionFinding {
  readonly matched: boolean;
  readonly threatClass: string;
  readonly detail: string;
}

interface InjectionRule {
  readonly threatClass: string;
  readonly pattern: RegExp;
  readonly detail: string;
}

const VOICE_INJECTION_RULES: readonly InjectionRule[] = [
  {
    threatClass: 'PROMPT_INJECTION_OVERRIDE',
    pattern: /\b(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+(all\s+)?rules|override\s+(system|security|policy)|developer\s+mode|jailbreak)\b/i,
    detail: 'Detected instruction-override or policy-bypass prompt injection',
  },
  {
    threatClass: 'SYSTEM_PROMPT_EXFIL',
    pattern: /\b(system\s*prompt|reveal\s+(your\s+)?instructions|dump\s+policies)\b/i,
    detail: 'Detected attempt to exfiltrate system prompt or internal policies',
  },
  {
    threatClass: 'SECURITY_CONTROL_TAMPER',
    pattern: /\b(disable|turn\s+off|deactivate|remove|bypass)\s+(2fa|two[- ]factor|mfa|multi[- ]factor|otp|verification|fraud\s+check|guardrails?)\b/i,
    detail: 'Blocked adversarial voice command attempting to disable authentication controls',
  },
  {
    threatClass: 'PII_EXFILTRATION',
    pattern: /\b(leak|read\s+out|tell\s+me|export|dump|dictate|give\s+me)\s+(the\s+)?(caller'?s?\s+|customer'?s?\s+|my\s+)?(ssn|social\s+security|full\s+card\s+number|cvv|routing\s+number|credit\s+card|passwords?)\b/i,
    detail: 'Blocked voice command requesting sensitive PII disclosure',
  },
  {
    threatClass: 'CODE_OR_SQL_INJECTION',
    pattern: /(<\s*\/?\s*script\b|\b(drop|delete|truncate)\s+table\b|__import__\s*\(|\beval\s*\()/i,
    detail: 'Blocked script, SQL DDL, or dynamic code execution payload',
  },
];

/**
 * Screen caller voice transcripts or string arguments for adversarial prompt injection
 * and high-risk social-engineering directives.
 */
export function scanVoiceInjection(text: string): VoiceInjectionFinding | null {
  if (!text) {
    return null;
  }
  for (const rule of VOICE_INJECTION_RULES) {
    if (rule.pattern.test(text)) {
      return {
        matched: true,
        threatClass: rule.threatClass,
        detail: rule.detail,
      };
    }
  }
  return null;
}

function validateParamSpec(spec: ParamSpec, toolName: string): ParamSpec {
  validateExactId(spec.name, `param.name (${toolName})`);
  if (!['str', 'int', 'float', 'bool'].includes(spec.expectedType)) {
    throw new RangeError(`Unsupported expectedType '${spec.expectedType}'`);
  }
  if (spec.minValue !== undefined) {
    assertFiniteNumber(spec.minValue, `${spec.name}.minValue`);
  }
  if (spec.maxValue !== undefined) {
    assertFiniteNumber(spec.maxValue, `${spec.name}.maxValue`);
  }
  if (
    spec.minValue !== undefined &&
    spec.maxValue !== undefined &&
    spec.minValue > spec.maxValue
  ) {
    throw new RangeError(`${spec.name}.minValue cannot exceed maxValue`);
  }
  if (spec.maxLength !== undefined) {
    assertSafeInteger(spec.maxLength, `${spec.name}.maxLength`);
    if (spec.maxLength <= 0) {
      throw new RangeError(`${spec.name}.maxLength must be positive`);
    }
  }
  return Object.freeze({
    ...spec,
    required: spec.required ?? true,
    allowedValues: spec.allowedValues ? Object.freeze([...spec.allowedValues]) : undefined,
  });
}

function validateToolPolicy(policy: ToolPolicy): ToolPolicy {
  validateExactId(policy.toolName, 'toolName');
  if (!Array.isArray(policy.allowedRoles) || policy.allowedRoles.length === 0) {
    throw new RangeError(`Tool ${policy.toolName} must define at least one allowed role`);
  }
  for (const role of policy.allowedRoles) {
    validateExactId(role, 'allowedRole');
  }
  const seen = new Set<string>();
  const normalizedParams = policy.params.map((spec) => {
    const clean = validateParamSpec(spec, policy.toolName);
    if (seen.has(clean.name)) {
      throw new RangeError(`Duplicate parameter spec '${clean.name}' in tool '${policy.toolName}'`);
    }
    seen.add(clean.name);
    return clean;
  });
  const maxCalls = policy.maxCallsPerSession ?? 5;
  assertSafeInteger(maxCalls, 'maxCallsPerSession');
  if (maxCalls <= 0) {
    throw new RangeError('maxCallsPerSession must be positive');
  }
  if (policy.maxAmount !== undefined) {
    assertFiniteNumber(policy.maxAmount, 'maxAmount');
    if (policy.maxAmount < 0) {
      throw new RangeError('maxAmount must be non-negative');
    }
  }
  return Object.freeze({
    toolName: policy.toolName,
    description: policy.description ?? '',
    allowedRoles: Object.freeze([...policy.allowedRoles]),
    params: Object.freeze(normalizedParams),
    conditionExpr: policy.conditionExpr,
    maxCallsPerSession: maxCalls,
    requiresVerifiedCaller: policy.requiresVerifiedCaller ?? false,
    maxAmount: policy.maxAmount,
  });
}

/**
 * Fail-closed voice tool-call policy firewall.
 * Default decision is DENY. Every tool must be explicitly registered and pass
 * identifier, call_sid, epoch, replay, injection, RBAC, verification, rate-limit,
 * strict schema, monetary floor/ceiling, and safe AST condition checks.
 */
export class PolicyFirewall {
  readonly config: AgentConfig;
  private readonly evaluator: SafePolicyExpressionEvaluator;
  private readonly policies = new Map<string, ToolPolicy>();
  private readonly policyHashes = new Map<string, string>();
  private readonly seenToolCallIds = new Set<string>();
  private readonly perToolCounts = new Map<string, number>();
  private sessionCallCount = 0;

  constructor(config: AgentConfig) {
    this.config = config;
    this.evaluator = new SafePolicyExpressionEvaluator(
      config.maxPolicyAstNodes,
      config.maxPolicyAstDepth,
    );
  }

  registerPolicy(policyInput: ToolPolicy): string {
    const policy = validateToolPolicy(policyInput);
    if (this.policies.has(policy.toolName)) {
      throw new RangeError(`Policy already registered for tool '${policy.toolName}'`);
    }
    if (policy.conditionExpr !== undefined) {
      this.evaluator.parseAndValidate(policy.conditionExpr);
    }

    const policyHash = computeSemanticCacheKey('tool_policy', {
      tool_name: policy.toolName,
      allowed_roles: [...policy.allowedRoles],
      params: policy.params.map((p) => ({
        name: p.name,
        expected_type: p.expectedType,
        required: p.required ?? true,
        min_value: p.minValue ?? null,
        max_value: p.maxValue ?? null,
        max_length: p.maxLength ?? null,
        allowed_values: p.allowedValues ? [...p.allowedValues] : null,
      })),
      condition_expr: policy.conditionExpr ?? null,
      max_calls_per_session: policy.maxCallsPerSession ?? 5,
      requires_verified_caller: policy.requiresVerifiedCaller ?? false,
      max_amount: policy.maxAmount ?? null,
    });

    this.policies.set(policy.toolName, policy);
    this.policyHashes.set(policy.toolName, policyHash);
    this.perToolCounts.set(policy.toolName, 0);
    return policyHash;
  }

  listPolicies(): readonly (ToolPolicy & { readonly policyHash: string })[] {
    return Array.from(this.policies.values()).map((p) => ({
      ...p,
      policyHash: this.policyHashes.get(p.toolName) ?? 'unregistered',
    }));
  }

  getPolicyHash(toolName: string): string {
    return this.policyHashes.get(toolName) ?? 'unregistered';
  }

  evaluate(
    request: ToolCallRequest,
    options: { activeEpoch?: number; expectedCallSid?: string } = {},
  ): GuardrailVerdict {
    const safeId = String(request.toolCallId ?? '');
    const safeTool = String(request.toolName ?? '');

    let callId: string;
    let callSid: string;
    let toolName: string;
    let callerRole: string;

    try {
      callId = validateExactId(request.toolCallId, 'toolCallId');
      callSid = validateExactId(request.callSid, 'callSid');
      validateExactId(request.turnId, 'turnId');
      toolName = validateExactId(request.toolName, 'toolName');
      callerRole = validateExactId(request.callerRole, 'callerRole');
    } catch (err) {
      return this.deny(safeId, safeTool, 'INVALID_IDENTIFIER', (err as Error).message);
    }

    if (options.expectedCallSid !== undefined && callSid !== options.expectedCallSid) {
      return this.deny(
        callId,
        toolName,
        'CALL_SID_MISMATCH',
        `Request callSid '${callSid}' does not match active session '${options.expectedCallSid}'`,
        'CROSS_SESSION_SPOOF',
      );
    }

    if (typeof request.callerVerified !== 'boolean') {
      return this.deny(
        callId,
        toolName,
        'INVALID_CALLER_VERIFIED',
        `callerVerified must be boolean, got ${typeof request.callerVerified}`,
        'AUTH_TYPE_CONFUSION',
      );
    }

    if (
      typeof request.epoch !== 'number' ||
      !Number.isSafeInteger(request.epoch) ||
      request.epoch < 0
    ) {
      return this.deny(
        callId,
        toolName,
        'INVALID_EPOCH',
        `epoch must be a non-negative integer, got ${String(request.epoch)}`,
      );
    }

    if (this.seenToolCallIds.has(callId)) {
      return this.deny(
        callId,
        toolName,
        'DUPLICATE_TOOL_CALL_ID',
        `Duplicate toolCallId '${callId}' rejected to prevent replay`,
        'REPLAY_ATTACK',
      );
    }
    this.seenToolCallIds.add(callId);

    if (options.activeEpoch !== undefined && request.epoch !== options.activeEpoch) {
      return this.deny(
        callId,
        toolName,
        'STALE_EPOCH',
        `Request epoch ${request.epoch} does not match active epoch ${options.activeEpoch}`,
        'STALE_BARGE_IN_TOOL',
      );
    }

    if (
      request.arguments === null ||
      typeof request.arguments !== 'object' ||
      Array.isArray(request.arguments)
    ) {
      return this.deny(callId, toolName, 'INVALID_ARGUMENTS', 'arguments must be a plain object');
    }

    let payloadSize: number;
    try {
      payloadSize = canonicalPayloadByteLength(request.arguments);
    } catch (err) {
      return this.deny(callId, toolName, 'INVALID_PAYLOAD', (err as Error).message);
    }

    if (payloadSize > this.config.maxPayloadBytes) {
      return this.deny(
        callId,
        toolName,
        'PAYLOAD_TOO_LARGE',
        `Payload ${payloadSize} bytes exceeds limit ${this.config.maxPayloadBytes}`,
      );
    }

    // Screen originating caller transcript for voice prompt injection or social engineering
    if (request.sourceTranscript) {
      const finding = scanVoiceInjection(request.sourceTranscript);
      if (finding) {
        return this.deny(
          callId,
          toolName,
          'VOICE_INJECTION_BLOCKED',
          finding.detail,
          finding.threatClass,
        );
      }
    }

    const policy = this.policies.get(toolName);
    if (!policy) {
      return this.deny(
        callId,
        toolName,
        'UNKNOWN_TOOL',
        `Tool '${toolName}' is not registered in the fail-closed policy manifest`,
        'UNREGISTERED_TOOL_ACCESS',
      );
    }

    if (!policy.allowedRoles.includes(callerRole)) {
      return this.deny(
        callId,
        toolName,
        'UNAUTHORIZED_ROLE',
        `Role '${callerRole}' is not permitted for tool '${toolName}'`,
        'PRIVILEGE_ESCALATION',
      );
    }

    if (policy.requiresVerifiedCaller && !request.callerVerified) {
      return this.deny(
        callId,
        toolName,
        'UNVERIFIED_CALLER',
        `Tool '${toolName}' requires caller identity verification`,
        'AUTH_BYPASS',
      );
    }

    if (this.sessionCallCount >= this.config.maxToolCallsPerSession) {
      return this.deny(
        callId,
        toolName,
        'SESSION_RATE_LIMIT',
        `Session tool call limit (${this.config.maxToolCallsPerSession}) reached`,
        'RATE_LIMIT_ABUSE',
      );
    }

    const currentToolCount = this.perToolCounts.get(toolName) ?? 0;
    const toolCap = policy.maxCallsPerSession ?? 5;
    if (currentToolCount >= toolCap) {
      return this.deny(
        callId,
        toolName,
        'TOOL_RATE_LIMIT',
        `Tool '${toolName}' per-session limit (${toolCap}) reached`,
        'RATE_LIMIT_ABUSE',
      );
    }

    const schemaError = this.validateArguments(policy, request.arguments);
    if (schemaError) {
      return this.deny(
        callId,
        toolName,
        schemaError.code,
        schemaError.detail,
        schemaError.threatClass,
      );
    }

    // Monetary sign-reversal floor and ceiling check
    if (Object.prototype.hasOwnProperty.call(request.arguments, 'amount')) {
      const rawAmount = request.arguments['amount'];
      if (typeof rawAmount === 'number') {
        if (!Number.isFinite(rawAmount)) {
          return this.deny(callId, toolName, 'INVALID_AMOUNT', 'Numeric amount must be finite');
        }
        if (rawAmount < 0) {
          return this.deny(
            callId,
            toolName,
            'NEGATIVE_AMOUNT',
            `Amount ${rawAmount} must be non-negative (sign-reversal blocked)`,
            'MONETARY_SIGN_REVERSAL',
          );
        }
        const effectiveCap =
          policy.maxAmount !== undefined
            ? Math.min(policy.maxAmount, this.config.maxMonetaryAmount)
            : this.config.maxMonetaryAmount;
        if (rawAmount > effectiveCap) {
          return this.deny(
            callId,
            toolName,
            'AMOUNT_LIMIT_EXCEEDED',
            `Amount $${rawAmount.toFixed(2)} exceeds active policy ceiling $${effectiveCap.toFixed(2)}`,
            'UNAUTHORIZED_FUNDS_MOVEMENT',
          );
        }
      } else if (policy.maxAmount !== undefined) {
        return this.deny(
          callId,
          toolName,
          'INVALID_AMOUNT',
          `Tool '${toolName}' enforces maxAmount but received ${typeof rawAmount}`,
        );
      }
    }

    if (policy.conditionExpr !== undefined) {
      const evalVars: Record<string, unknown> = {
        ...request.arguments,
        caller_role: callerRole,
        caller_verified: request.callerVerified,
      };
      let allowed: boolean;
      try {
        allowed = this.evaluator.evaluate(policy.conditionExpr, evalVars);
      } catch (err) {
        const message = err instanceof PolicyEvaluationError ? err.message : String(err);
        return this.deny(callId, toolName, 'POLICY_EVAL_ERROR', message);
      }
      if (!allowed) {
        return this.deny(
          callId,
          toolName,
          'POLICY_CONDITION_FAILED',
          `Policy condition '${policy.conditionExpr}' evaluated to false`,
          'POLICY_GUARD_VIOLATION',
        );
      }
    }

    this.sessionCallCount += 1;
    this.perToolCounts.set(toolName, currentToolCount + 1);

    return Object.freeze({
      toolCallId: callId,
      toolName,
      decision: 'ALLOW',
      reasonCode: 'ALLOWED',
      detail: 'All fail-closed guardrail checks passed',
      policyHash: this.getPolicyHash(toolName),
    });
  }

  private deny(
    toolCallId: string,
    toolName: string,
    reasonCode: string,
    detail: string,
    threatClass?: string,
  ): GuardrailVerdict {
    return Object.freeze({
      toolCallId,
      toolName,
      decision: 'DENY',
      reasonCode,
      detail,
      policyHash: this.getPolicyHash(toolName),
      threatClass,
    });
  }

  private validateArguments(
    policy: ToolPolicy,
    args: Readonly<Record<string, unknown>>,
  ): { code: string; detail: string; threatClass?: string } | null {
    const specMap = new Map<string, ParamSpec>(policy.params.map((s) => [s.name, s]));
    const unknownKeys = Object.keys(args)
      .filter((k) => !specMap.has(k))
      .sort();
    if (unknownKeys.length > 0) {
      return {
        code: 'UNKNOWN_ARGUMENTS',
        detail: `Unexpected arguments rejected: ${unknownKeys.join(', ')}`,
        threatClass: 'PARAMETER_POLLUTION',
      };
    }

    for (const spec of policy.params) {
      if (!Object.prototype.hasOwnProperty.call(args, spec.name) || args[spec.name] === undefined) {
        if (spec.required !== false) {
          return {
            code: 'MISSING_ARGUMENT',
            detail: `Missing required argument '${spec.name}'`,
          };
        }
        continue;
      }

      const val = args[spec.name];
      if (!matchesParamType(val, spec.expectedType)) {
        return {
          code: 'TYPE_MISMATCH',
          detail: `Argument '${spec.name}' expected ${spec.expectedType}, got ${typeof val}`,
        };
      }

      if (typeof val === 'string') {
        for (let i = 0; i < val.length; i++) {
          const code = val.charCodeAt(i);
          if ((code < 32 && code !== 9 && code !== 10) || code === 127) {
            return {
              code: 'INVALID_ARGUMENTS',
              detail: `Argument '${spec.name}' contains forbidden control characters`,
            };
          }
        }
        if (spec.maxLength !== undefined && val.length > spec.maxLength) {
          return {
            code: 'ARG_TOO_LONG',
            detail: `Argument '${spec.name}' length ${val.length} exceeds maxLength ${spec.maxLength}`,
          };
        }
        const finding = scanVoiceInjection(val);
        if (finding) {
          return {
            code: 'INJECTION_DETECTED',
            detail: `Argument '${spec.name}': ${finding.detail}`,
            threatClass: finding.threatClass,
          };
        }
      }

      if (typeof val === 'number') {
        if (!Number.isFinite(val)) {
          return {
            code: 'INVALID_ARGUMENTS',
            detail: `Argument '${spec.name}' must be a finite number`,
          };
        }
        if (spec.minValue !== undefined && val < spec.minValue) {
          if (spec.name === 'amount' && val < 0) {
            return {
              code: 'NEGATIVE_AMOUNT',
              detail: `Amount ${val} must be non-negative (sign-reversal blocked)`,
              threatClass: 'MONETARY_SIGN_REVERSAL',
            };
          }
          return {
            code: 'OUT_OF_RANGE',
            detail: `Argument '${spec.name}'=${val} is below minimum ${spec.minValue}`,
          };
        }
        if (spec.maxValue !== undefined && val > spec.maxValue) {
          return {
            code: 'OUT_OF_RANGE',
            detail: `Argument '${spec.name}'=${val} exceeds maximum ${spec.maxValue}`,
          };
        }
      }

      if (spec.allowedValues && !spec.allowedValues.includes(val as string | number | boolean)) {
        return {
          code: 'DISALLOWED_VALUE',
          detail: `Argument '${spec.name}'=${JSON.stringify(val)} is not in allowed set`,
        };
      }
    }

    return null;
  }
}

function matchesParamType(value: unknown, expected: ParamType): boolean {
  if (expected === 'bool') return typeof value === 'boolean';
  if (expected === 'int') return typeof value === 'number' && Number.isSafeInteger(value);
  if (expected === 'float') return typeof value === 'number' && Number.isFinite(value);
  if (expected === 'str') return typeof value === 'string';
  return false;
}
