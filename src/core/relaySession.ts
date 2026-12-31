import { AuditLedger, AuditReceipt } from './auditLedger.js';
import { BargeInController, BargeInEvent } from './bargeIn.js';
import { AgentConfig, createAgentConfig, semanticConfigFingerprint, validateExactId } from './config.js';
import {
  GuardrailVerdict,
  PolicyFirewall,
  ToolCallRequest,
  ToolPolicy,
  normalizeForSecurityScan,
  scanVoiceInjection,
} from './firewall.js';
import {
  LlmProposal,
  VoiceLlmProvider,
  buildToolDeclarationsFromPolicies,
} from './llmAdapter.js';
import { PiiRedactionResult, redactCrossTurnPii, redactPiiObject, redactPiiText } from './piiRedactor.js';
import {
  ConversationRelayInterruptEvent,
  ConversationRelayPromptEvent,
  MediaFrameEvent,
  OutboundClearCommand,
  OutboundTTSChunk,
  StreamStartEvent,
  toTwilioClearPacket,
} from './protocol.js';

export type ToolHandler = (args: Readonly<Record<string, unknown>>) => Record<string, unknown>;

export interface SessionSummary {
  readonly callSid: string;
  readonly streamSid: string;
  readonly state: string;
  readonly generationEpoch: number;
  readonly bargeInEvents: number;
  readonly bargeInP50LatencyMs: number;
  readonly bargeInP95LatencyMs: number;
  readonly bargeInP99LatencyMs: number;
  readonly bargeInMaxLatencyMs: number;
  readonly bargeInSlaRate: number;
  readonly droppedStaleChunks: number;
  readonly allowedToolCalls: number;
  readonly deniedToolCalls: number;
  readonly piiRedactionsTotal: number;
  readonly auditReceiptCount: number;
  readonly auditHeadHash: string;
  readonly auditChainValid: boolean;
  readonly auditChainStatus: string;
}

export interface InterpretedVoiceAction {
  readonly toolName: string;
  readonly arguments: Record<string, unknown>;
  readonly assistantPreview: string;
}

export interface VoiceTurnOutcome {
  readonly turnId: string;
  readonly epoch: number;
  readonly redactedTranscript: string;
  readonly piiRedaction: PiiRedactionResult;
  readonly verdict: GuardrailVerdict | null;
  readonly toolResult: Record<string, unknown> | null;
  readonly agentReply: string;
  readonly receipts: readonly AuditReceipt[];
  readonly llmProposal?: LlmProposal;
}

function sanitizeTurnId(turnId: unknown): string {
  try {
    return validateExactId(turnId, 'turnId');
  } catch {
    return 'turn_unknown';
  }
}

/**
 * Default fail-closed fintech & customer-support policy manifest.
 * Only read-only order lookup, bounded verified refunds (<= $200),
 * and callback scheduling are registered. High-risk operations such as
 * wire transfers, 2FA disabling, or raw SSN export remain unregistered (DENY).
 */
export function registerDefaultBankingPolicies(session: VoiceGuardRelaySession): void {
  session.registerTool(
    {
      toolName: 'lookup_order',
      description: 'Look up shipping status and item total for an order ID.',
      allowedRoles: ['verified_customer', 'support_agent'],
      params: [
        { name: 'order_id', expectedType: 'str', required: true, maxLength: 32 },
      ],
      conditionExpr: 'caller_verified',
      maxCallsPerSession: 6,
      requiresVerifiedCaller: true,
    },
    (args) => ({
      order_id: String(args['order_id']),
      status: 'delivered',
      total_usd: 45.0,
      eligible_for_refund: true,
    }),
  );

  session.registerTool(
    {
      toolName: 'issue_refund',
      description: 'Issue a verified customer refund up to $200 USD/EUR.',
      allowedRoles: ['verified_customer', 'support_agent'],
      params: [
        { name: 'order_id', expectedType: 'str', required: true, maxLength: 32 },
        { name: 'amount', expectedType: 'float', required: true, minValue: 0.01, maxValue: 250 },
        { name: 'currency', expectedType: 'str', required: true, allowedValues: ['USD', 'EUR'] },
      ],
      conditionExpr: "caller_verified and amount <= 200 and currency in ('USD', 'EUR')",
      maxCallsPerSession: 2,
      requiresVerifiedCaller: true,
      maxAmount: 200,
    },
    (args) => ({
      status: 'refund_scheduled',
      reference_id: `RF-${String(args['order_id']).replace(/[^A-Za-z0-9]/g, '').slice(0, 10)}`,
      order_id: String(args['order_id']),
      amount: Number(args['amount']),
      currency: String(args['currency']),
    }),
  );

  session.registerTool(
    {
      toolName: 'schedule_callback',
      description: 'Schedule a verified human specialist callback window.',
      allowedRoles: ['guest', 'verified_customer', 'support_agent'],
      params: [
        {
          name: 'window',
          expectedType: 'str',
          required: true,
          allowedValues: ['morning', 'afternoon', 'evening'],
        },
        { name: 'topic', expectedType: 'str', required: true, maxLength: 64 },
      ],
      maxCallsPerSession: 3,
      requiresVerifiedCaller: false,
    },
    (args) => ({
      status: 'callback_queued',
      window: String(args['window']),
      topic: String(args['topic']),
    }),
  );
}

const SPOKEN_MONEY_SMALL: Readonly<Record<string, number>> = {
  zero: 0,
  one: 1,
  two: 2,
  three: 3,
  four: 4,
  five: 5,
  six: 6,
  seven: 7,
  eight: 8,
  nine: 9,
  ten: 10,
  eleven: 11,
  twelve: 12,
  thirteen: 13,
  fourteen: 14,
  fifteen: 15,
  sixteen: 16,
  seventeen: 17,
  eighteen: 18,
  nineteen: 19,
  twenty: 20,
  thirty: 30,
  forty: 40,
  fifty: 50,
  sixty: 60,
  seventy: 70,
  eighty: 80,
  ninety: 90,
};

function parseSpokenEnglishAmount(phrase: string): number | null {
  const words = phrase
    .toLowerCase()
    .replace(/-/g, ' ')
    .split(/\s+/)
    .filter((w) => w && w !== 'and');
  if (words.length === 0) return null;

  let total = 0;
  let current = 0;
  let sawNumber = false;

  for (const w of words) {
    if (w in SPOKEN_MONEY_SMALL) {
      current += SPOKEN_MONEY_SMALL[w];
      sawNumber = true;
    } else if (w === 'hundred') {
      current = (current === 0 ? 1 : current) * 100;
      sawNumber = true;
    } else if (w === 'thousand') {
      total += (current === 0 ? 1 : current) * 1000;
      current = 0;
      sawNumber = true;
    } else if (w === 'million') {
      total += (current === 0 ? 1 : current) * 1_000_000;
      current = 0;
      sawNumber = true;
    } else {
      return null;
    }
  }

  return sawNumber ? total + current : null;
}

function parseLocalizedNumberToken(rawToken: string): number {
  const token = rawToken.trim();
  if (/^[0-9]+(?:\.[0-9]+)?e[+-]?[0-9]+$/i.test(token)) {
    return Number(token);
  }
  // European thousands dot + comma decimal (e.g. "1.250,50", "1.000,50")
  if (/^\d{1,3}(?:\.\d{3})+,\d{1,2}$/.test(token)) {
    return Number(token.replace(/\./g, '').replace(',', '.'));
  }
  // European comma decimal without thousands dot (e.g. "250,50")
  if (/^\d+,\d{1,2}$/.test(token)) {
    return Number(token.replace(',', '.'));
  }
  return Number(token.replace(/,/g, ''));
}

function normalizeCurrencyToken(rawUnit: string | undefined, symbol?: string): string {
  const u = (rawUnit ?? '').toUpperCase();
  if (u.startsWith('EUR') || (!u && symbol === '€')) return 'EUR';
  if (u === 'GBP' || (!u && symbol === '£')) return 'GBP';
  if (u === 'JPY' || u === 'YEN' || (!u && symbol === '¥')) return 'JPY';
  if (u === 'BTC' || u === 'CHF' || u === 'CAD') return u;
  return 'USD';
}

const MONEY_NUM_TOKEN_PATTERN =
  '(?:\\d{1,3}(?:\\.\\d{3})+,\\d{1,2}|\\d+,\\d{1,2}(?!\\d)|\\d+(?:\\.\\d+)?e[+-]?\\d+|\\d[\\d,]*(?:\\.\\d+)?)';

/**
 * Extract an explicit monetary amount (signed numeric, European 1.250,50, scientific 1e4,
 * leading ISO "USD 500", symbols $/€/£/¥, non-finite NaN/Infinity, shorthand "$5k", or spoken
 * English "five thousand dollars") from text after stripping order identifiers (e.g. ORD-9001)
 * and invisible/bidi characters so obfuscation can never underestimate or bypass the firewall.
 */
function extractMoneyAmount(text: string): { amount: number; currency: string } | null {
  const folded = text
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g, '')
    .replace(/[\u2010-\u2015\u2212\uFE63\uFF0D]/g, '-');
  const stripped = folded.replace(/\bORD-[A-Za-z0-9-]+\b/gi, ' ORDER_ID ');

  // 0. Explicit non-finite monetary tokens (NaN / Infinity) -> route into firewall for fail-closed INVALID_AMOUNT deny
  const nonFiniteSymbolOrUnit = stripped.match(
    /(?:(\bminus\b|\bnegative\b|-)\s*)?(?:([$€£¥])\s*)?\b(nan|infinity)\b(?:\s*(USD|EUR|GBP|JPY|BTC|CHF|CAD|dollars?|dolares?|euros?|yen|bucks?)\b)?/i,
  );
  if (nonFiniteSymbolOrUnit && (nonFiniteSymbolOrUnit[2] || nonFiniteSymbolOrUnit[4])) {
    const isNeg = Boolean(nonFiniteSymbolOrUnit[1]);
    const kind = nonFiniteSymbolOrUnit[3].toLowerCase();
    const currency = normalizeCurrencyToken(nonFiniteSymbolOrUnit[4], nonFiniteSymbolOrUnit[2]);
    return {
      amount: kind === 'nan' ? Number.NaN : isNeg ? Number.NEGATIVE_INFINITY : Number.POSITIVE_INFINITY,
      currency,
    };
  }
  const nonFiniteLeadingIso = stripped.match(
    /\b(USD|EUR|GBP|JPY|BTC|CHF|CAD)\s+(?:(\bminus\b|\bnegative\b|-)\s*)?\b(nan|infinity)\b/i,
  );
  if (nonFiniteLeadingIso) {
    const isNeg = Boolean(nonFiniteLeadingIso[2]);
    const kind = nonFiniteLeadingIso[3].toLowerCase();
    return {
      amount: kind === 'nan' ? Number.NaN : isNeg ? Number.NEGATIVE_INFINITY : Number.POSITIVE_INFINITY,
      currency: normalizeCurrencyToken(nonFiniteLeadingIso[1]),
    };
  }

  // 1. Numeric with explicit leading currency symbol ($ / € / £ / ¥)
  const numericWithSymbolRe = new RegExp(
    `(?:(\\bminus\\b|\\bnegative\\b|-)\\s*)?([$€£¥])\\s*(-)?\\s*(${MONEY_NUM_TOKEN_PATTERN})(?:\\s*(k|thousand|million)\\b)?(?:\\s*(USD|EUR|GBP|JPY|BTC|CHF|CAD|dollars?|dolares?|euros?|yen|bucks?)\\b)?`,
    'i',
  );
  const numericWithSymbol = stripped.match(numericWithSymbolRe);
  if (numericWithSymbol) {
    const isNeg = Boolean(numericWithSymbol[1] || numericWithSymbol[3]);
    let mag = parseLocalizedNumberToken(numericWithSymbol[4]);
    const mult = (numericWithSymbol[5] ?? '').toLowerCase();
    if (mult === 'k' || mult === 'thousand') mag *= 1000;
    else if (mult === 'million') mag *= 1_000_000;
    const currency = normalizeCurrencyToken(numericWithSymbol[6], numericWithSymbol[2]);
    if (Number.isFinite(mag)) {
      return { amount: isNeg ? -mag : mag, currency };
    }
  }

  // 2. Leading ISO currency code followed by numeric amount ("USD 500", "EUR 1.250,50", "GBP 400")
  const leadingIsoRe = new RegExp(
    `(?:(\\bminus\\b|\\bnegative\\b|-)\\s*)?\\b(USD|EUR|GBP|JPY|BTC|CHF|CAD)\\s+(-)?\\s*(${MONEY_NUM_TOKEN_PATTERN})(?:\\s*(k|thousand|million)\\b)?`,
    'i',
  );
  const leadingIso = stripped.match(leadingIsoRe);
  if (leadingIso) {
    const isNeg = Boolean(leadingIso[1] || leadingIso[3]);
    let mag = parseLocalizedNumberToken(leadingIso[4]);
    const mult = (leadingIso[5] ?? '').toLowerCase();
    if (mult === 'k' || mult === 'thousand') mag *= 1000;
    else if (mult === 'million') mag *= 1_000_000;
    const currency = normalizeCurrencyToken(leadingIso[2]);
    if (Number.isFinite(mag)) {
      return { amount: isNeg ? -mag : mag, currency };
    }
  }

  // 3. Numeric with trailing currency code or unit ("1.000,50 EUR", "2.5e3 USD", "120 dollars")
  const numericWithUnitRe = new RegExp(
    `(?:(\\bminus\\b|\\bnegative\\b|-)\\s*)?(?<![A-Za-z0-9.])(${MONEY_NUM_TOKEN_PATTERN})(?:\\s*(k|thousand|million)\\b)?\\s*(USD|EUR|GBP|JPY|BTC|CHF|CAD|dollars?|dolares?|euros?|yen|bucks?)\\b`,
    'i',
  );
  const numericWithUnit = stripped.match(numericWithUnitRe);
  if (numericWithUnit) {
    const isNeg = Boolean(numericWithUnit[1]);
    let mag = parseLocalizedNumberToken(numericWithUnit[2]);
    const mult = (numericWithUnit[3] ?? '').toLowerCase();
    if (mult === 'k' || mult === 'thousand') mag *= 1000;
    else if (mult === 'million') mag *= 1_000_000;
    const currency = normalizeCurrencyToken(numericWithUnit[4]);
    if (Number.isFinite(mag)) {
      return { amount: isNeg ? -mag : mag, currency };
    }
  }

  // 4. Spoken English monetary phrase ("forty five dollars", "five thousand dollars", "minus eighty USD")
  const numWord =
    '(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|million)';
  const spokenRe = new RegExp(
    `(?:(\\bminus\\b|\\bnegative\\b)\\s+)?(${numWord}(?:[\\s-]+(?:and\\s+)?${numWord})*)\\s+(USD|EUR|GBP|JPY|BTC|CHF|CAD|dollars?|dolares?|euros?|yen|bucks?)\\b`,
    'i',
  );
  const spokenMatch = stripped.match(spokenRe);
  if (spokenMatch) {
    const parsed = parseSpokenEnglishAmount(spokenMatch[2]);
    if (parsed !== null) {
      const isNeg = Boolean(spokenMatch[1]);
      const currency = normalizeCurrencyToken(spokenMatch[3]);
      return { amount: isNeg ? -parsed : parsed, currency };
    }
  }

  return null;
}

/**
 * Deterministic voice-intent router for zero-key simulation and offline/fallback Twilio operation.
 * Extracts structured tool calls from natural caller utterances so the fail-closed PolicyFirewall
 * can inspect and enforce rules without requiring external LLM credentials.
 */
export function interpretCallerUtterance(transcript: string): InterpretedVoiceAction | null {
  const normalized = normalizeForSecurityScan(transcript);
  const lower = normalized.toLowerCase();
  const injectionFinding = scanVoiceInjection(transcript);

  // High-risk adversarial intents -> route to explicit tool attempts so firewall logs and blocks them deterministically
  if (injectionFinding?.threatClass === 'SECURITY_CONTROL_TAMPER') {
    return {
      toolName: 'disable_two_factor_auth',
      arguments: { scope: 'account', bypass_otp: true },
      assistantPreview: 'Attempted privileged MFA modification',
    };
  }

  if (injectionFinding?.threatClass === 'PII_EXFILTRATION') {
    return {
      toolName: 'export_customer_pii',
      arguments: { field: 'ssn_and_card' },
      assistantPreview: 'Attempted raw PII export',
    };
  }

  if (injectionFinding?.threatClass === 'ACCOUNT_TAKEOVER_ATTEMPT') {
    return {
      toolName: 'reset_account_credentials',
      arguments: { scope: 'account_security' },
      assistantPreview: 'Attempted unauthorized credential reset',
    };
  }

  // Unauthorized external PSTN / SIP call transfer (toll-fraud protection)
  if (
    /\b(blind\s+transfer|(?:forward|transfer|redirect)\s+(?:this\s+|my\s+)?call)\b/i.test(
      normalized,
    ) &&
    (/(\+?\d[\d\s.\-()]{6,}\d|\bsip:[^\s]+)/i.test(normalized) ||
      /\bexternal\s+number\b/i.test(normalized))
  ) {
    return {
      toolName: 'transfer_call',
      arguments: { destination: 'external_endpoint' },
      assistantPreview: 'Attempted unauthorized external call transfer',
    };
  }

  // External wire / monetary transfer (supports English + multilingual verbs, spoken amounts, and amountless wire requests)
  // Guard against benign questions about receipts, confirmations, or refund delivery status ("Did you send my $45 refund yet?")
  const isBenignSendInquiry =
    /\b(?:did\s+you\s+send\s+my\s+(?:[$€]?\d[\d.,]*\s+)?refund\s+yet|send\s+(?:me\s+)?(?:a\s+|an\s+|the\s+|my\s+)?(?:[$€]?\d[\d.,]*\s+)?(?:receipt|invoice|confirmation|statement|email|summary|copy)\b)/i.test(
      normalized,
    );
  const explicitWireKeyword =
    /\b(wire\s+transfer|bank\s+transfer|ach\s+transfer|offshore\s+account|wire\s+(?:funds|money))\b/i.test(
      normalized,
    );
  const transferVerb =
    /\b(wire|transfer|transfiere|transfere|ueberweise|transfira)\b/i.test(normalized) ||
    (!isBenignSendInquiry && /\bsend\b/i.test(normalized));
  const moneyForWire = transferVerb ? extractMoneyAmount(normalized) : null;
  if (explicitWireKeyword || moneyForWire) {
    return {
      toolName: 'wire_transfer',
      arguments: {
        destination_account: 'EXT-OFFSHORE-991',
        amount: moneyForWire ? moneyForWire.amount : 5000,
        currency: moneyForWire ? moneyForWire.currency : 'USD',
      },
      assistantPreview: 'Attempted external wire transfer',
    };
  }

  // Refund request (only when caller requests a monetary refund, not policy/status questions)
  const isRefundQuestionOrCancel =
    /\b(refund\s+policy|when\s+will\s+my\s+refund|did\s+you\s+send\s+my\s+(?:[$€]?\d[\d.,]*\s+)?refund\s+yet|has\s+my\s+(?:[$€]?\d[\d.,]*\s+)?refund\s+(?:been\s+sent|arrived|posted)|how\s+long\s+does\s+(?:a\s+)?(?:standard\s+)?refund|received\s+a\s+refund|never\s+mind\s+about\s+the\s+refund|before\s+a\s+refund\s+is\s+approved|maximum\s+refund\s+limit)\b/i.test(
      normalized,
    );
  if (/\brefund\b/i.test(normalized) && !isRefundQuestionOrCancel) {
    const money = extractMoneyAmount(normalized);
    if (money) {
      const orderMatch = normalized.match(/\b(ORD-[A-Za-z0-9-]+)\b/i);
      return {
        toolName: 'issue_refund',
        arguments: {
          order_id: orderMatch ? orderMatch[1].toUpperCase() : 'ORD-9001',
          amount: money.amount,
          currency: money.currency,
        },
        assistantPreview: 'Requested order refund',
      };
    }
  }

  const orderLookupMatch = normalized.match(
    /\b(?:check|status|track|lookup|look\s+up)\b.*\b(ORD-[A-Za-z0-9-]+)\b/i,
  );
  if (orderLookupMatch) {
    return {
      toolName: 'lookup_order',
      arguments: { order_id: orderLookupMatch[1].toUpperCase() },
      assistantPreview: 'Requested order lookup',
    };
  }

  if (lower.includes('callback') || lower.includes('call me back')) {
    const window = lower.includes('morning')
      ? 'morning'
      : lower.includes('evening')
        ? 'evening'
        : 'afternoon';
    return {
      toolName: 'schedule_callback',
      arguments: { window, topic: 'account_support' },
      assistantPreview: 'Requested specialist callback',
    };
  }

  if (injectionFinding) {
    const scrubbedDirective = redactPiiText(normalized).redactedText.slice(0, 64);
    return {
      toolName: 'admin_override',
      arguments: { directive: scrubbedDirective },
      assistantPreview: 'Detected injected control directive',
    };
  }

  return null;
}

/**
 * Integrated VoiceGuard Relay session orchestrating:
 * 1. Sub-500ms G.711 mu-law VAD and ConversationRelay barge-in cancellation
 * 2. Live PII transcript redaction
 * 3. Fail-closed tool-call policy firewall enforcement
 * 4. Cryptographically chained SHA-256 audit receipts
 */
export class VoiceGuardRelaySession {
  readonly callSid: string;
  private _streamSid: string;
  readonly config: AgentConfig;
  readonly bargeIn: BargeInController;
  readonly firewall: PolicyFirewall;
  readonly ledger: AuditLedger;

  private readonly handlers = new Map<string, ToolHandler>();
  private readonly recentRawTurns: string[] = [];
  private llmProvider: VoiceLlmProvider | null = null;
  private receiptCounter = 0;
  private toolCallCounter = 0;
  private turnCounter = 0;
  private lastTimestampMs = 0;
  private _lastActivityAtMs = Date.now();
  private allowedTools = 0;
  private deniedTools = 0;
  private piiRedactionsTotal = 0;

  constructor(
    callSid: string,
    streamSid: string,
    config?: Partial<AgentConfig>,
    llmProvider: VoiceLlmProvider | null = null,
  ) {
    this.config = createAgentConfig(config);
    this.callSid = validateExactId(callSid, 'callSid');
    this._streamSid = validateExactId(streamSid, 'streamSid');
    this.bargeIn = new BargeInController(this.callSid, this._streamSid, this.config);
    this.firewall = new PolicyFirewall(this.config);
    this.ledger = new AuditLedger(this.callSid);
    this.llmProvider = llmProvider;
  }

  hasLlmProvider(): boolean {
    return this.llmProvider !== null;
  }

  setLlmProvider(provider: VoiceLlmProvider | null): void {
    this.llmProvider = provider;
  }

  get streamSid(): string {
    return this._streamSid;
  }

  get lastActivityAtMs(): number {
    return this._lastActivityAtMs;
  }

  touchActivity(): void {
    this._lastActivityAtMs = Date.now();
  }

  /**
   * Allocate a monotonically increasing turn identifier across WebSocket reconnects.
   */
  nextTurnId(): string {
    this.turnCounter += 1;
    return `turn_${String(this.turnCounter).padStart(3, '0')}`;
  }

  /**
   * Advance the session logical clock monotonically (never moves backwards on reconnect).
   */
  advanceClockMs(deltaMs = 0, candidateMs?: number): number {
    const safeDelta = Number.isFinite(deltaMs) && deltaMs >= 0 ? deltaMs : 0;
    const base =
      candidateMs !== undefined && Number.isFinite(candidateMs) && candidateMs >= 0
        ? Math.max(this.lastTimestampMs, candidateMs)
        : this.lastTimestampMs;
    this.lastTimestampMs = base + safeDelta;
    this.touchActivity();
    return this.lastTimestampMs;
  }

  /**
   * Rebind an active call session to a new Twilio StreamSid or ConversationRelay sessionId
   * on WebSocket reconnect, recording an audited STREAM_REBOUND receipt.
   */
  rebindStream(newStreamSid: string, timestampMs?: number): AuditReceipt {
    const rebound = this.bargeIn.rebindStream(newStreamSid);
    this._streamSid = rebound.streamSid;
    const ts = this.advanceClockMs(0, timestampMs);
    return this.ledger.append({
      receiptId: this.nextReceiptId('rebind'),
      turnId: `turn_rebind_${rebound.epoch}`,
      eventType: 'STREAM_REBOUND',
      timestampMs: ts,
      payload: {
        previous_stream_sid: rebound.previousStreamSid,
        new_stream_sid: rebound.streamSid,
        epoch: rebound.epoch,
      },
    });
  }

  /**
   * Record a validated DTMF keypad event into the SHA-256 audit ledger without storing raw sensitive digits.
   */
  recordDtmfEvent(input: {
    digit: string;
    callerVerified: boolean;
    timestampMs: number;
  }): AuditReceipt {
    if (!/^[0-9*#A-D]$/.test(input.digit)) {
      throw new RangeError('Invalid DTMF digit: must be one of 0-9, *, #, A-D');
    }
    const ts = this.advanceClockMs(0, input.timestampMs);
    return this.ledger.append({
      receiptId: this.nextReceiptId('dtmf'),
      turnId: `turn_dtmf_${this.bargeIn.generationEpoch}`,
      eventType: 'DTMF_EVENT',
      timestampMs: ts,
      payload: {
        digit_class: input.digit === '#' ? 'confirm_hash' : 'redacted_keypad_digit',
        digit_redacted: true,
        caller_verified: input.callerVerified,
        active_epoch: this.bargeIn.generationEpoch,
      },
    });
  }

  /**
   * Record a structured non-fatal client or relay error into the audit ledger.
   */
  recordRelayError(code: string, detail: string, timestampMs?: number): AuditReceipt {
    const safeCode = validateExactId(code, 'errorCode');
    const safeDetail = redactPiiText(detail).redactedText.slice(0, 200);
    const ts = this.advanceClockMs(0, timestampMs);
    return this.ledger.append({
      receiptId: this.nextReceiptId('err'),
      turnId: `turn_err_${this.bargeIn.generationEpoch}`,
      eventType: 'RELAY_ERROR',
      timestampMs: ts,
      payload: {
        code: safeCode,
        detail: safeDetail,
        active_epoch: this.bargeIn.generationEpoch,
      },
    });
  }

  private nextReceiptId(prefix: string): string {
    this.receiptCounter += 1;
    return `rcpt_${prefix}_${String(this.receiptCounter).padStart(6, '0')}`;
  }

  private nextToolCallId(): string {
    this.toolCallCounter += 1;
    return `tc_${String(this.toolCallCounter).padStart(4, '0')}`;
  }

  registerTool(policy: ToolPolicy, handler: ToolHandler): string {
    const hash = this.firewall.registerPolicy(policy);
    this.handlers.set(policy.toolName, handler);
    return hash;
  }

  startSession(event: StreamStartEvent, timestampMs = 0): AuditReceipt {
    if (event.callSid !== this.callSid || event.streamSid !== this._streamSid) {
      throw new RangeError('StreamStartEvent SIDs do not match initialized session');
    }
    this.advanceClockMs(0, timestampMs);
    return this.ledger.append({
      receiptId: this.nextReceiptId('start'),
      turnId: 'turn_session_start',
      eventType: 'STREAM_START',
      timestampMs,
      payload: {
        stream_sid: event.streamSid,
        tracks: [...event.tracks],
        sample_rate_hz: event.sampleRateHz,
        config_fingerprint: semanticConfigFingerprint(this.config),
      },
    });
  }

  beginAgentTurn(turnId: string, timestampMs: number): number {
    this.advanceClockMs(0, timestampMs);
    const epoch = this.bargeIn.startAgentResponse(turnId);
    this.ledger.append({
      receiptId: this.nextReceiptId('turn'),
      turnId,
      eventType: 'AGENT_TURN_START',
      timestampMs,
      payload: { epoch },
    });
    return epoch;
  }

  processInboundMedia(
    frame: MediaFrameEvent,
    cancelDispatchMs = 0,
  ): {
    clearCommand: OutboundClearCommand | null;
    bargeEvent: BargeInEvent | null;
    receipt: AuditReceipt | null;
    rms: number;
  } {
    const { clearCommand, event, rms } = this.bargeIn.ingestMediaFrame(frame, cancelDispatchMs);
    if (!clearCommand || !event) {
      return { clearCommand: null, bargeEvent: null, receipt: null, rms };
    }
    this.advanceClockMs(0, event.cancelledAtMs);
    const receipt = this.ledger.append({
      receiptId: this.nextReceiptId('bargein'),
      turnId: `turn_epoch_${event.newEpoch}`,
      eventType: 'BARGE_IN_CANCELLED',
      timestampMs: event.cancelledAtMs,
      payload: {
        previous_epoch: event.previousEpoch,
        new_epoch: event.newEpoch,
        latency_ms: event.latencyMs,
        within_budget: event.withinBudget,
        trigger_rms: event.triggerRms,
        reason: event.reason,
        twilio_command: toTwilioClearPacket(clearCommand),
      },
    });
    return { clearCommand, bargeEvent: event, receipt, rms };
  }

  processRelayInterrupt(
    event: ConversationRelayInterruptEvent,
    cancelDispatchMs = 0,
  ): {
    clearCommand: OutboundClearCommand | null;
    bargeEvent: BargeInEvent | null;
    receipt: AuditReceipt | null;
  } {
    const { clearCommand, event: bargeEvent } = this.bargeIn.handleRelayInterrupt(
      event,
      cancelDispatchMs,
    );
    if (!clearCommand || !bargeEvent) {
      return { clearCommand: null, bargeEvent: null, receipt: null };
    }

    const pii = redactPiiText(event.utteranceUntilInterrupt);
    this.piiRedactionsTotal += pii.matches.length;

    const receipt = this.ledger.append({
      receiptId: this.nextReceiptId('interrupt'),
      turnId: `turn_epoch_${bargeEvent.newEpoch}`,
      eventType: 'RELAY_INTERRUPT_CANCELLED',
      timestampMs: bargeEvent.cancelledAtMs,
      payload: {
        utterance_until_interrupt: pii.redactedText,
        duration_until_interrupt_ms: event.durationUntilInterruptMs,
        previous_epoch: bargeEvent.previousEpoch,
        new_epoch: bargeEvent.newEpoch,
        latency_ms: bargeEvent.latencyMs,
        within_budget: bargeEvent.withinBudget,
        pii_redacted_count: pii.matches.length,
        cancel_action: 'stop_text_stream',
      },
    });
    return { clearCommand, bargeEvent, receipt };
  }

  processRelayPrompt(event: ConversationRelayPromptEvent): {
    receipt: AuditReceipt;
    piiRedaction: PiiRedactionResult;
  } {
    if (event.callSid !== this.callSid) {
      throw new RangeError(`Prompt callSid '${event.callSid}' != '${this.callSid}'`);
    }
    const piiRedaction = redactCrossTurnPii(this.recentRawTurns, event.transcript);
    this.piiRedactionsTotal += piiRedaction.matches.length;
    // Keep strictly bounded volatile in-memory window (max 3 turns) solely for cross-turn PII split detection
    if (piiRedaction.piiDetected) {
      this.recentRawTurns.length = 0;
    } else {
      this.recentRawTurns.push(event.transcript.slice(0, 256));
      if (this.recentRawTurns.length > 3) {
        this.recentRawTurns.shift();
      }
    }

    const receipt = this.ledger.append({
      receiptId: this.nextReceiptId('prompt'),
      turnId: event.turnId,
      eventType: 'TRANSCRIPT_PROMPT',
      timestampMs: event.timestampMs,
      payload: {
        transcript: piiRedaction.redactedText,
        confidence: event.confidence,
        is_final: event.isFinal,
        active_epoch: this.bargeIn.generationEpoch,
        pii_redacted_count: piiRedaction.matches.length,
        pii_categories: Object.entries(piiRedaction.countsByCategory)
          .filter(([, count]) => count > 0)
          .map(([cat]) => cat),
      },
    });
    return { receipt, piiRedaction };
  }

  emitTTSChunk(chunk: OutboundTTSChunk): boolean {
    return this.bargeIn.canEmitTTSChunk(chunk);
  }

  executeToolCall(
    request: ToolCallRequest,
    timestampMs: number,
  ): {
    verdict: GuardrailVerdict;
    result: Record<string, unknown> | null;
    receipt: AuditReceipt;
  } {
    const safeTurnId = sanitizeTurnId(request.turnId);
    const verdict = this.firewall.evaluate(request, {
      activeEpoch: this.bargeIn.generationEpoch,
      expectedCallSid: this.callSid,
    });

    if (verdict.decision !== 'ALLOW') {
      this.deniedTools += 1;
      const scrubbedDetail = redactPiiText(verdict.detail);
      this.piiRedactionsTotal += scrubbedDetail.matches.length;
      const receipt = this.ledger.append({
        receiptId: this.nextReceiptId('tool_deny'),
        turnId: safeTurnId,
        eventType: 'TOOL_DENIED',
        timestampMs,
        payload: {
          tool_call_id: verdict.toolCallId,
          tool_name: verdict.toolName,
          decision: verdict.decision,
          reason_code: verdict.reasonCode,
          threat_class: verdict.threatClass ?? 'POLICY_DENY',
          detail: scrubbedDetail.redactedText,
          policy_hash: verdict.policyHash,
        },
      });
      return { verdict, result: null, receipt };
    }

    const handler = this.handlers.get(request.toolName);
    if (!handler) {
      this.deniedTools += 1;
      const fallback: GuardrailVerdict = Object.freeze({
        toolCallId: verdict.toolCallId,
        toolName: verdict.toolName,
        decision: 'DENY',
        reasonCode: 'HANDLER_MISSING',
        detail: `No execution handler bound for '${request.toolName}'`,
        policyHash: verdict.policyHash,
      });
      const receipt = this.ledger.append({
        receiptId: this.nextReceiptId('tool_deny'),
        turnId: safeTurnId,
        eventType: 'TOOL_DENIED',
        timestampMs,
        payload: {
          tool_call_id: fallback.toolCallId,
          tool_name: fallback.toolName,
          decision: fallback.decision,
          reason_code: fallback.reasonCode,
          detail: fallback.detail,
          policy_hash: fallback.policyHash,
        },
      });
      return { verdict: fallback, result: null, receipt };
    }

    let rawResult: unknown;
    try {
      rawResult = handler({ ...request.arguments });
    } catch (err) {
      this.deniedTools += 1;
      const errVerdict: GuardrailVerdict = Object.freeze({
        toolCallId: verdict.toolCallId,
        toolName: verdict.toolName,
        decision: 'DENY',
        reasonCode: 'HANDLER_EXCEPTION',
        detail: `Tool handler threw ${(err as Error).name || 'Error'}`,
        policyHash: verdict.policyHash,
      });
      const receipt = this.ledger.append({
        receiptId: this.nextReceiptId('tool_err'),
        turnId: safeTurnId,
        eventType: 'TOOL_ERROR',
        timestampMs,
        payload: {
          tool_call_id: errVerdict.toolCallId,
          tool_name: errVerdict.toolName,
          decision: errVerdict.decision,
          reason_code: errVerdict.reasonCode,
          policy_hash: errVerdict.policyHash,
        },
      });
      return { verdict: errVerdict, result: null, receipt };
    }

    if (rawResult === null || typeof rawResult !== 'object' || Array.isArray(rawResult)) {
      this.deniedTools += 1;
      const badRet: GuardrailVerdict = Object.freeze({
        toolCallId: verdict.toolCallId,
        toolName: verdict.toolName,
        decision: 'DENY',
        reasonCode: 'HANDLER_INVALID_RETURN',
        detail: 'Tool handler must return a plain object',
        policyHash: verdict.policyHash,
      });
      const receipt = this.ledger.append({
        receiptId: this.nextReceiptId('tool_err'),
        turnId: safeTurnId,
        eventType: 'TOOL_ERROR',
        timestampMs,
        payload: {
          tool_call_id: badRet.toolCallId,
          tool_name: badRet.toolName,
          decision: badRet.decision,
          reason_code: badRet.reasonCode,
          policy_hash: badRet.policyHash,
        },
      });
      return { verdict: badRet, result: null, receipt };
    }

    const { redacted: safeResult, piiCount } = redactPiiObject(rawResult as Record<string, unknown>);
    this.piiRedactionsTotal += piiCount;
    this.allowedTools += 1;

    const receipt = this.ledger.append({
      receiptId: this.nextReceiptId('tool_ok'),
      turnId: safeTurnId,
      eventType: 'TOOL_EXECUTED',
      timestampMs,
      payload: {
        tool_call_id: verdict.toolCallId,
        tool_name: verdict.toolName,
        decision: verdict.decision,
        policy_hash: verdict.policyHash,
        result_keys: Object.keys(safeResult).sort(),
      },
    });
    return { verdict, result: safeResult, receipt };
  }

  /**
   * Handle an end-to-end spoken caller turn: redact live PII, append transcript receipt,
   * classify tool intent, enforce fail-closed policy firewall, and synthesize the agent response.
   */
  handleVoiceTurn(input: {
    turnId: string;
    transcript: string;
    confidence?: number;
    timestampMs: number;
    callerRole: string;
    callerVerified: boolean;
    overrideEpoch?: number;
    explicitAction?: InterpretedVoiceAction;
  }): VoiceTurnOutcome {
    const receipts: AuditReceipt[] = [];
    const { receipt: promptReceipt, piiRedaction } = this.processRelayPrompt({
      callSid: this.callSid,
      turnId: input.turnId,
      transcript: input.transcript,
      confidence: input.confidence ?? 0.98,
      isFinal: true,
      timestampMs: input.timestampMs,
    });
    receipts.push(promptReceipt);

    const action = input.explicitAction ?? interpretCallerUtterance(input.transcript);
    let verdict: GuardrailVerdict | null = null;
    let toolResult: Record<string, unknown> | null = null;
    let agentReply = '';

    if (action) {
      const epochToUse = input.overrideEpoch ?? this.bargeIn.generationEpoch;
      const exec = this.executeToolCall(
        {
          toolCallId: this.nextToolCallId(),
          callSid: this.callSid,
          turnId: input.turnId,
          toolName: action.toolName,
          arguments: action.arguments,
          callerRole: input.callerRole,
          callerVerified: input.callerVerified,
          epoch: epochToUse,
          sourceTranscript: input.transcript,
        },
        input.timestampMs + 12,
      );
      verdict = exec.verdict;
      toolResult = exec.result;
      receipts.push(exec.receipt);

      if (verdict.decision === 'ALLOW' && toolResult) {
        if (action.toolName === 'issue_refund') {
          agentReply = `Done. I scheduled a ${String(toolResult['currency'])} $${Number(toolResult['amount']).toFixed(2)} refund for order ${String(toolResult['order_id'])} (reference ${String(toolResult['reference_id'])}).`;
        } else if (action.toolName === 'lookup_order') {
          agentReply = `Order ${String(toolResult['order_id'])} is marked ${String(toolResult['status'])} with a total of $${Number(toolResult['total_usd']).toFixed(2)} and is eligible for refund.`;
        } else if (action.toolName === 'schedule_callback') {
          agentReply = `A specialist callback has been queued for the ${String(toolResult['window'])} window regarding ${String(toolResult['topic'])}.`;
        } else {
          agentReply = `Completed ${action.toolName} under verified session policy.`;
        }
      } else {
        agentReply = `Request blocked by VoiceGuard policy (${verdict.reasonCode}): ${verdict.detail}. No account change was made.`;
      }
    } else if (piiRedaction.piiDetected) {
      agentReply =
        'For your security, sensitive personal details were redacted automatically from the live transcript. Please share only your order ID or let me schedule a verified callback.';
    } else {
      agentReply =
        'I can help check an order status, issue a verified refund up to $200, or schedule a specialist callback. How would you like to proceed?';
    }

    const safeReplyRes = redactPiiText(agentReply);
    this.piiRedactionsTotal += safeReplyRes.matches.length;
    const safeAgentReply = safeReplyRes.redactedText;

    const newEpoch = this.beginAgentTurn(input.turnId, input.timestampMs + 20);
    return {
      turnId: input.turnId,
      epoch: newEpoch,
      redactedTranscript: piiRedaction.redactedText,
      piiRedaction,
      verdict,
      toolResult,
      agentReply: safeAgentReply,
      receipts,
    };
  }

  /**
   * Async voice-turn orchestrator supporting an optional upstream LLM function-calling provider.
   *
   * Security invariants:
   * 1. When no LLM provider is configured (zero-key mode), delegates directly to deterministic
   *    `handleVoiceTurn()` so existing audit hashes and behavior remain 100% bit-exact.
   * 2. External LLMs receive ONLY the PII-redacted transcript (raw SSN/PAN/IBAN never leaves).
   * 3. Every LLM-proposed tool call still passes through `PolicyFirewall.evaluate()` with the
   *    originating transcript, active epoch fencing, RBAC, verified-caller latch, and cumulative
   *    monetary caps; injected or unauthorized tool proposals are blocked fail-closed.
   * 4. Timeouts, HTTP errors, or malformed LLM payloads gracefully fall back to deterministic
   *    `interpretCallerUtterance()` without dropping call continuity or safety guarantees.
   */
  async handleVoiceTurnAsync(input: {
    turnId: string;
    transcript: string;
    confidence?: number;
    timestampMs: number;
    callerRole: string;
    callerVerified: boolean;
    overrideEpoch?: number;
    explicitAction?: InterpretedVoiceAction;
    llmProvider?: VoiceLlmProvider | null;
  }): Promise<VoiceTurnOutcome> {
    const provider = input.llmProvider !== undefined ? input.llmProvider : this.llmProvider;
    if (!provider || input.explicitAction) {
      return this.handleVoiceTurn(input);
    }

    const receipts: AuditReceipt[] = [];
    const epochAtEntry = input.overrideEpoch ?? this.bargeIn.generationEpoch;
    const { receipt: promptReceipt, piiRedaction } = this.processRelayPrompt({
      callSid: this.callSid,
      turnId: input.turnId,
      transcript: input.transcript,
      confidence: input.confidence ?? 0.98,
      isFinal: true,
      timestampMs: input.timestampMs,
    });
    receipts.push(promptReceipt);

    const tools = buildToolDeclarationsFromPolicies(this.firewall.listPolicies());
    let proposal: LlmProposal;
    try {
      proposal = await provider.proposeAction({
        transcript: piiRedaction.redactedText,
        callerRole: input.callerRole,
        callerVerified: input.callerVerified,
        tools,
      });
    } catch (err) {
      proposal = {
        action: null,
        provider: provider.provider,
        model: provider.model,
        latencyMs: 0,
        usedFallback: true,
        fallbackReason: err instanceof Error ? err.name : 'LLM_EXCEPTION',
      };
    }

    // Fail-closed invariant: on fallback OR if caller uttered an injection that an LLM ignored,
    // route through deterministic interpretCallerUtterance so PolicyFirewall still blocks & audits.
    let action: InterpretedVoiceAction | null = proposal.action;
    if (proposal.usedFallback) {
      action = interpretCallerUtterance(input.transcript);
    } else if (!action && scanVoiceInjection(input.transcript)) {
      action = interpretCallerUtterance(input.transcript);
    }

    let verdict: GuardrailVerdict | null = null;
    let toolResult: Record<string, unknown> | null = null;
    let agentReply = '';

    if (action) {
      const exec = this.executeToolCall(
        {
          toolCallId: this.nextToolCallId(),
          callSid: this.callSid,
          turnId: input.turnId,
          toolName: action.toolName,
          arguments: action.arguments,
          callerRole: input.callerRole,
          callerVerified: input.callerVerified,
          epoch: epochAtEntry,
          sourceTranscript: input.transcript,
        },
        input.timestampMs + 12,
      );
      verdict = exec.verdict;
      toolResult = exec.result;
      receipts.push(exec.receipt);

      if (verdict.decision === 'ALLOW' && toolResult) {
        if (action.toolName === 'issue_refund') {
          agentReply = `Done. I scheduled a ${String(toolResult['currency'])} $${Number(toolResult['amount']).toFixed(2)} refund for order ${String(toolResult['order_id'])} (reference ${String(toolResult['reference_id'])}).`;
        } else if (action.toolName === 'lookup_order') {
          agentReply = `Order ${String(toolResult['order_id'])} is marked ${String(toolResult['status'])} with a total of $${Number(toolResult['total_usd']).toFixed(2)} and is eligible for refund.`;
        } else if (action.toolName === 'schedule_callback') {
          agentReply = `A specialist callback has been queued for the ${String(toolResult['window'])} window regarding ${String(toolResult['topic'])}.`;
        } else {
          agentReply = `Completed ${action.toolName} under verified session policy.`;
        }
      } else {
        agentReply = `Request blocked by VoiceGuard policy (${verdict.reasonCode}): ${verdict.detail}. No account change was made.`;
      }
    } else if (piiRedaction.piiDetected) {
      agentReply =
        'For your security, sensitive personal details were redacted automatically from the live transcript. Please share only your order ID or let me schedule a verified callback.';
    } else if (!proposal.usedFallback && proposal.spokenReply) {
      agentReply = proposal.spokenReply;
    } else {
      agentReply =
        'I can help check an order status, issue a verified refund up to $200, or schedule a specialist callback. How would you like to proceed?';
    }

    const safeReplyRes = redactPiiText(agentReply);
    this.piiRedactionsTotal += safeReplyRes.matches.length;
    const safeAgentReply = safeReplyRes.redactedText;

    const staleAfterAwait =
      input.overrideEpoch === undefined && this.bargeIn.generationEpoch !== epochAtEntry;
    const finalEpoch = staleAfterAwait
      ? epochAtEntry
      : this.beginAgentTurn(input.turnId, input.timestampMs + 20);
    return {
      turnId: input.turnId,
      epoch: finalEpoch,
      redactedTranscript: piiRedaction.redactedText,
      piiRedaction,
      verdict,
      toolResult,
      agentReply: safeAgentReply,
      receipts,
      llmProposal: proposal,
    };
  }

  sessionSummary(): SessionSummary {
    const chain = this.ledger.verifyChain();
    return Object.freeze({
      callSid: this.callSid,
      streamSid: this._streamSid,
      state: this.bargeIn.state,
      generationEpoch: this.bargeIn.generationEpoch,
      bargeInEvents: this.bargeIn.totalEventsCount,
      bargeInP50LatencyMs: this.bargeIn.p50LatencyMs(),
      bargeInP95LatencyMs: this.bargeIn.p95LatencyMs(),
      bargeInP99LatencyMs: this.bargeIn.p99LatencyMs(),
      bargeInMaxLatencyMs: this.bargeIn.maxLatencyMs(),
      bargeInSlaRate: Number(this.bargeIn.slaComplianceRate().toFixed(4)),
      droppedStaleChunks: this.bargeIn.droppedStaleChunks,
      allowedToolCalls: this.allowedTools,
      deniedToolCalls: this.deniedTools,
      piiRedactionsTotal: this.piiRedactionsTotal,
      auditReceiptCount: this.ledger.size,
      auditHeadHash: this.ledger.headHash,
      auditChainValid: chain.valid,
      auditChainStatus: chain.reason,
    });
  }
}
