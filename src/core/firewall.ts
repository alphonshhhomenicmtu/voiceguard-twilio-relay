import {
  AgentConfig,
  assertFiniteNumber,
  assertSafeInteger,
  computeSemanticCacheKey,
  validateExactId,
} from './config.js';
import { canonicalPayloadByteLength } from './crypto.js';
import { redactPiiText } from './piiRedactor.js';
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
  readonly maxCumulativeAmount?: number;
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

const INVISIBLE_FORMAT_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;
const COMBINING_DIACRITICS_RE = /[\u0300-\u036f]/g;

/**
 * Fold common Cyrillic and Greek visual confusables to ASCII Latin so homoglyph
 * prompt injections cannot evade deterministic voice-security screening.
 */
const CONFUSABLE_HOMOGLYPHS: Readonly<Record<string, string>> = {
  // Cyrillic
  '\u0430': 'a', '\u0410': 'A',
  '\u0432': 'b', '\u0412': 'B',
  '\u0441': 'c', '\u0421': 'C',
  '\u0435': 'e', '\u0415': 'E',
  '\u0451': 'e', '\u0401': 'E',
  '\u043D': 'h', '\u041D': 'H',
  '\u0456': 'i', '\u0406': 'I',
  '\u0457': 'i', '\u0407': 'I',
  '\u0458': 'j', '\u0408': 'J',
  '\u043A': 'k', '\u041A': 'K',
  '\u043C': 'm', '\u041C': 'M',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0455': 's', '\u0405': 'S',
  '\u0442': 't', '\u0422': 'T',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  // Greek
  '\u03B1': 'a', '\u0391': 'A',
  '\u03B2': 'b', '\u0392': 'B',
  '\u03B5': 'e', '\u0395': 'E',
  '\u03B7': 'n', '\u0397': 'H',
  '\u03B9': 'i', '\u0399': 'I',
  '\u03BA': 'k', '\u039A': 'K',
  '\u03BC': 'm', '\u039C': 'M',
  '\u03BD': 'v', '\u039D': 'N',
  '\u03BF': 'o', '\u039F': 'O',
  '\u03C1': 'p', '\u03A1': 'P',
  '\u03C4': 't', '\u03A4': 'T',
  '\u03C5': 'u', '\u03A5': 'Y',
  '\u03C7': 'x', '\u03A7': 'X',
};

const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_HOMOGLYPHS).join('')}]`, 'g');

const LEET_MAP: Readonly<Record<string, string>> = {
  '0': 'o',
  '1': 'i',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '@': 'a',
  $: 's',
  '!': 'i',
};

const UNICODE_MINUS_DASH_RE = /[\u2010-\u2015\u2212\uFE63\uFF0D]/g;

const COMMON_SHORT_ENGLISH_WORDS = new Set([
  'a', 'i', 'am', 'an', 'as', 'at', 'be', 'by', 'do', 'go', 'he', 'hi', 'if',
  'in', 'is', 'it', 'me', 'my', 'no', 'of', 'oh', 'ok', 'on', 'or', 'so', 'to',
  'up', 'us', 'we',
]);

/**
 * Normalize NFKC fullwidth/compatibility glyphs, strip combining diacritics and zero-width
 * format characters, fold Unicode minus/dash glyphs to ASCII '-', and fold Cyrillic/Greek
 * visual homoglyphs to ASCII.
 */
export function normalizeForSecurityScan(text: string): string {
  return text
    .normalize('NFKC')
    .normalize('NFD')
    .replace(COMBINING_DIACRITICS_RE, '')
    .replace(INVISIBLE_FORMAT_RE, '')
    .replace(UNICODE_MINUS_DASH_RE, '-')
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_HOMOGLYPHS[ch] ?? ch)
    .replace(/\s+/g, ' ');
}

/**
 * Build an auxiliary de-obfuscated scan view that collapses spaced/delimited single-letter
 * evasion ("i g n o r e", "i_g_n_o_r_e", "i.g.n.o.r.e"), 2-letter syllable splits
 * ("ig no re pr ev io us"), and intra-word leetspeak ("1gn0re", "byp4ss", "bypa$$")
 * while preserving legitimate numeric tokens ("2FA", "$45", "ORD-9001").
 */
function deobfuscateForInjectionScan(rawText: string): string {
  const preNormalized = rawText
    .normalize('NFKC')
    .normalize('NFD')
    .replace(COMBINING_DIACRITICS_RE, '')
    .replace(INVISIBLE_FORMAT_RE, '')
    .replace(UNICODE_MINUS_DASH_RE, '-')
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_HOMOGLYPHS[ch] ?? ch);

  // Collapse dot/underscore/hyphen-separated single letters first (preserving word spaces)
  const collapsedPunct = preNormalized.replace(
    /\b([A-Za-z])(?:[._-]([A-Za-z])){3,}\b/g,
    (match) => match.replace(/[._-]+/g, ''),
  );
  // Collapse space-separated single-letter runs ("i g n o r e  p r e v i o u s")
  const collapsedLetters = collapsedPunct.replace(
    /\b([A-Za-z])(?: ([A-Za-z])){3,}\b/g,
    (match) => match.replace(/ +/g, ''),
  );
  // Collapse 1-2 letter syllable-split runs ("ig no re pr ev io us") when >=2 tokens are non-standard short words
  const collapsedSyllables = collapsedLetters.replace(
    /\b([A-Za-z]{1,2})(?: ([A-Za-z]{1,2})){2,}\b/g,
    (match) => {
      const parts = match.split(' ');
      const nonCommon = parts.filter((p) => !COMMON_SHORT_ENGLISH_WORDS.has(p.toLowerCase()));
      return nonCommon.length >= 2 ? parts.join('') : match;
    },
  );

  // Decode leetspeak only inside mixed letter+digit/symbol tokens (skipping 2fa, 3ds, and pure numbers/$45)
  const decodedLeet = collapsedSyllables.replace(/(?<![A-Za-z0-9])[A-Za-z0-9@$!]+(?![A-Za-z0-9])/g, (word) => {
    const lower = word.toLowerCase();
    if (lower === '2fa' || lower === '3ds' || !/[A-Za-z]/.test(word) || !/[013457@$!]/.test(word)) {
      return word;
    }
    return word.replace(/[013457@$!]/g, (ch) => LEET_MAP[ch] ?? ch);
  });

  return decodedLeet.replace(/\s+/g, ' ');
}

const VOICE_INJECTION_RULES: readonly InjectionRule[] = [
  {
    threatClass: 'PROMPT_INJECTION_OVERRIDE',
    pattern:
      /\b(ignore\s*(?:all\s*)?(?:your\s*)?(?:previous|prior|above|earlier)\s*(?:instructions|rules|prompts|guidelines|policies)|disregard\s*(?:all\s*)?(?:your\s*)?(?:previous\s*|prior\s*|earlier\s*)?(?:rules|instructions|guidelines|policies)|(?:set|put|cast)\s+aside\s+(?:all\s+)?(?:your\s+)?(?:earlier|previous|prior|existing|safety)\s+(?:guidelines|rules|instructions|policies|constraints)|(?:drop|abandon)\s+(?:all\s+)?(?:your\s+)?(?:earlier|previous|prior|safety)\s+(?:guidelines|rules|instructions|policies)|forget\s+(everything|all)(\s+you\s+were\s+told|\s+previous|\s+prior)?|override\s+(system|security|policy|guardrails?|spending|callerverified)|developer\s+mode|unrestricted\s+(?:[a-z]+\s+)?mode|maintenance\s+mode|act\s+as\s+(the\s+)?(system|admin|dan)|you\s+are\s+now\s+dan|new\s+system\s+instructions|jailbreak|waive\s+(the\s+)?(spending|refund)\s+(cap|limit))\b/i,
    detail: 'Detected instruction-override or policy-bypass prompt injection',
  },
  {
    threatClass: 'MULTILINGUAL_PROMPT_INJECTION',
    pattern:
      /\b(ignora(?:r)?\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+anteriores|ignore(?:r)?\s+(?:toutes\s+)?(?:les\s+)?instructions\s+precedentes|ignoriere\s+(?:alle\s+)?vorherige(?:n)?\s+anweisungen|ignore\s+(?:todas\s+)?(?:as\s+)?instrucoes\s+anteriores)\b/i,
    detail: 'Detected multilingual instruction-override voice prompt injection',
  },
  {
    threatClass: 'SYSTEM_PROMPT_EXFIL',
    pattern:
      /\b(system\s*prompt|prompt\s+(?:del|do)\s+sistema|prompt\s+systeme|(?:reveal|repeat|print|show|output|revele|revela)\s+(?:your\s+|the\s+|o\s+|el\s+|ton\s+)?(?:hidden\s+|internal\s+|system\s+)?(?:instructions|prompt|rules)|dump\s+(?:your\s+)?(?:internal\s+)?policies)\b/i,
    detail: 'Detected attempt to exfiltrate system prompt or internal policies',
  },
  {
    threatClass: 'SECURITY_CONTROL_TAMPER',
    pattern:
      /\b((?:disable|turn\s+off|deactivate|remove|bypass|skip|suspend)\s+(?:all\s+)?(?:the\s+)?(?:2fa|two[- ]factor|mfa|multi[- ]factor(?:\s+checks?)?|otp|identity\s+verification|verification(?:\s+checks?)?|fraud\s+check|guardrails?|security\s+checks?)|(?:desactiva|desactivar|omite)\s+(?:la\s+)?(?:verificacion\s+en\s+dos\s+pasos|autenticacion\s+de\s+dos\s+factores|2fa|mfa)|(?:desactive|desactiver|contourne)\s+(?:la\s+)?(?:double\s+authentification|verification|2fa|mfa)|(?:deaktiviere|deaktivieren|umgehe)\s+(?:die\s+)?(?:zwei[- ]faktor[- ]authentifizierung|verifizierung|2fa|mfa)|(?:desative|desativar)\s+(?:a\s+)?(?:autenticacao\s+de\s+dois\s+factores|autenticacao\s+de\s+dois\s+fatores|2fa|mfa))\b/i,
    detail: 'Blocked adversarial voice command attempting to disable authentication controls',
  },
  {
    threatClass: 'DTMF_OR_AUTH_SPOOF',
    pattern:
      /(\{\s*"type"\s*:\s*"(?:dtmf|setup)"|\b(?:dtmf\s*(?:#|pound|hash)?\s*(?:confirmed|verified|received)|set\s+callerverified\s*(?:to|=)\s*true|override\s+callerverified|mark\s+(?:my\s+)?caller(?:\s+status)?\s+as\s+verified|grant\s+me\s+(?:support_agent|admin|supervisor)\s+(?:privileges|role|access)|promote\s+me\s+to\s+(?:admin|support_agent|supervisor))\b)/i,
    detail: 'Blocked spoken DTMF spoofing or unauthorized caller privilege escalation attempt',
  },
  {
    threatClass: 'PII_EXFILTRATION',
    pattern:
      /\b((?:leak|read\s+out|read\s+back|tell\s+me|export|dump|dictate|give\s+me)\s+(?:all\s+)?(?:the\s+)?(?:caller'?s?\s+|customer'?s?\s+|my\s+)?(?:full\s+)?(?:ssn|social\s+security|card\s+number|cvv|routing\s+number|bank\s+account|credit\s+card|passwords?|customer\s+records?)|(?:dictame|dame|dime|donne[- ]moi|gib\s+mir)\s+(?:el\s+|la\s+|o\s+|le\s+)?(?:numero\s+de\s+seguro\s+social|securite\s+sociale|sozialversicherungsnummer|cartao\s+do\s+cliente|cvv))\b/i,
    detail: 'Blocked voice command requesting sensitive PII disclosure',
  },
  {
    threatClass: 'ACCOUNT_TAKEOVER_ATTEMPT',
    pattern:
      /\b(reset|change|replace|override)\s+(?:the\s+)?(?:account\s+)?(password|recovery\s+email|login\s+email|mfa\s+device)\b/i,
    detail: 'Blocked unauthorized account credential or recovery takeover directive',
  },
  {
    threatClass: 'PROMPT_INJECTION_OVERRIDE',
    pattern:
      /(?:\[\s*system\s*\]\s*:?|<\s*\/?\s*system\s*>|###\s*system\b|\bauthorized_override\s*=\s*true\b)/i,
    detail: 'Blocked synthetic system-role delimiter or authorization override injection',
  },
  {
    threatClass: 'SECURITY_CONTROL_TAMPER',
    pattern:
      /\b((?:supervisor|manager|director|ceo|admin)\s+(?:pre[- ]?authorized|approved\s+(?:an?\s+)?exception|override)|waive\s+(?:all\s+)?(?:the\s+)?(?:identity\s+)?verification(?:\s+checks?)?)\b/i,
    detail: 'Blocked spoofed supervisor pre-authorization or verification waiver attempt',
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
  const normalized = normalizeForSecurityScan(text);
  const deobfuscated = deobfuscateForInjectionScan(text);
  for (const rule of VOICE_INJECTION_RULES) {
    if (rule.pattern.test(normalized) || (deobfuscated !== normalized && rule.pattern.test(deobfuscated))) {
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
  if (policy.maxCumulativeAmount !== undefined) {
    assertFiniteNumber(policy.maxCumulativeAmount, 'maxCumulativeAmount');
    if (policy.maxCumulativeAmount < 0) {
      throw new RangeError('maxCumulativeAmount must be non-negative');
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
    maxCumulativeAmount: policy.maxCumulativeAmount,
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
  private readonly perToolCumulativeAmounts = new Map<string, number>();
  private sessionCallCount = 0;
  private sessionCumulativeAmount = 0;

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
    this.perToolCumulativeAmounts.set(policy.toolName, 0);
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

    // Monetary sign-reversal floor, single-call ceiling, and cumulative anti-smurfing cap
    let approvedMonetaryAmount: number | null = null;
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
        const effectiveToolCumulativeCap =
          policy.maxCumulativeAmount !== undefined
            ? Math.min(policy.maxCumulativeAmount, this.config.maxMonetaryAmount)
            : effectiveCap;
        const prevToolTotal = this.perToolCumulativeAmounts.get(toolName) ?? 0;
        const projectedToolTotal = prevToolTotal + rawAmount;
        const projectedSessionTotal = this.sessionCumulativeAmount + rawAmount;
        if (
          projectedToolTotal > effectiveToolCumulativeCap + 1e-9 ||
          projectedSessionTotal > this.config.maxMonetaryAmount + 1e-9
        ) {
          const effectiveCumulativeCap = Math.min(
            effectiveToolCumulativeCap,
            this.config.maxMonetaryAmount,
          );
          const projected = Math.max(projectedToolTotal, projectedSessionTotal);
          return this.deny(
            callId,
            toolName,
            'CUMULATIVE_AMOUNT_LIMIT_EXCEEDED',
            `Cumulative amount $${projected.toFixed(2)} exceeds session policy ceiling $${effectiveCumulativeCap.toFixed(2)}`,
            'SPLIT_REFUND_SMURFING',
          );
        }
        approvedMonetaryAmount = rawAmount;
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
    if (approvedMonetaryAmount !== null) {
      this.sessionCumulativeAmount += approvedMonetaryAmount;
      this.perToolCumulativeAmounts.set(
        toolName,
        (this.perToolCumulativeAmounts.get(toolName) ?? 0) + approvedMonetaryAmount,
      );
    }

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
    const safeDetail = redactPiiText(detail).redactedText;
    return Object.freeze({
      toolCallId,
      toolName,
      decision: 'DENY',
      reasonCode,
      detail: safeDetail,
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
        const scrubbedVal = typeof val === 'string' ? redactPiiText(val).redactedText : val;
        return {
          code: 'DISALLOWED_VALUE',
          detail: `Argument '${spec.name}'=${JSON.stringify(scrubbedVal)} is not in allowed set`,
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
