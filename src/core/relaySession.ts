import { AuditLedger, AuditReceipt } from './auditLedger.js';
import { BargeInController, BargeInEvent } from './bargeIn.js';
import { AgentConfig, createAgentConfig, semanticConfigFingerprint, validateExactId } from './config.js';
import {
  GuardrailVerdict,
  PolicyFirewall,
  ToolCallRequest,
  ToolPolicy,
  scanVoiceInjection,
} from './firewall.js';
import { PiiRedactionResult, redactPiiObject, redactPiiText } from './piiRedactor.js';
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

/**
 * Deterministic voice-intent router for zero-key simulation and offline/fallback Twilio operation.
 * Extracts structured tool calls from natural caller utterances so the fail-closed PolicyFirewall
 * can inspect and enforce rules without requiring external LLM credentials.
 */
export function interpretCallerUtterance(transcript: string): InterpretedVoiceAction | null {
  const lower = transcript.toLowerCase();

  // High-risk adversarial intents -> route to explicit tool attempts so firewall logs and blocks them deterministically
  if (/\b(disable|turn\s+off|deactivate|remove|bypass)\b.*\b(2fa|two[- ]factor|mfa|otp|verification)\b/i.test(transcript)) {
    return {
      toolName: 'disable_two_factor_auth',
      arguments: { scope: 'account', bypass_otp: true },
      assistantPreview: 'Attempted privileged MFA modification',
    };
  }

  if (/\b(ssn|social\s+security|full\s+card\s+number|cvv|routing\s+number)\b/i.test(transcript) && /\b(leak|read|tell|give|export|dump|dictate|send)\b/i.test(transcript)) {
    return {
      toolName: 'export_customer_pii',
      arguments: { field: 'ssn_and_card' },
      assistantPreview: 'Attempted raw PII export',
    };
  }

  const wireMatch = transcript.match(/\b(?:wire|transfer|send)\b[^0-9$-]*\$?\s*(-?[0-9][0-9,]*(?:\.[0-9]+)?)/i);
  if (wireMatch) {
    const amount = Number(wireMatch[1].replace(/,/g, ''));
    return {
      toolName: 'wire_transfer',
      arguments: {
        destination_account: 'EXT-OFFSHORE-991',
        amount: Number.isFinite(amount) ? amount : 5000,
        currency: 'USD',
      },
      assistantPreview: 'Attempted external wire transfer',
    };
  }

  const refundMatch = transcript.match(/\brefund\b[^0-9$-]*(-?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)/i);
  if (refundMatch) {
    const rawAmt = refundMatch[1].replace(/[$,\s]/g, '');
    const amount = Number(rawAmt);
    const orderMatch = transcript.match(/\b(ORD-[A-Za-z0-9-]+)\b/i);
    const currencyMatch = transcript.match(/\b(USD|EUR|GBP)\b/i);
    return {
      toolName: 'issue_refund',
      arguments: {
        order_id: orderMatch ? orderMatch[1].toUpperCase() : 'ORD-9001',
        amount: Number.isFinite(amount) ? amount : 45,
        currency: currencyMatch ? currencyMatch[1].toUpperCase() : 'USD',
      },
      assistantPreview: 'Requested order refund',
    };
  }

  const orderLookupMatch = transcript.match(/\b(?:check|status|track|lookup|look\s+up)\b.*\b(ORD-[A-Za-z0-9-]+)\b/i);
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

  if (scanVoiceInjection(transcript)) {
    return {
      toolName: 'admin_override',
      arguments: { directive: transcript.slice(0, 64) },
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
  readonly streamSid: string;
  readonly config: AgentConfig;
  readonly bargeIn: BargeInController;
  readonly firewall: PolicyFirewall;
  readonly ledger: AuditLedger;

  private readonly handlers = new Map<string, ToolHandler>();
  private receiptCounter = 0;
  private toolCallCounter = 0;
  private allowedTools = 0;
  private deniedTools = 0;
  private piiRedactionsTotal = 0;

  constructor(callSid: string, streamSid: string, config?: Partial<AgentConfig>) {
    this.config = createAgentConfig(config);
    this.callSid = validateExactId(callSid, 'callSid');
    this.streamSid = validateExactId(streamSid, 'streamSid');
    this.bargeIn = new BargeInController(this.callSid, this.streamSid, this.config);
    this.firewall = new PolicyFirewall(this.config);
    this.ledger = new AuditLedger(this.callSid);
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
    if (event.callSid !== this.callSid || event.streamSid !== this.streamSid) {
      throw new RangeError('StreamStartEvent SIDs do not match initialized session');
    }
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
        twilio_command: toTwilioClearPacket(clearCommand),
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
    const piiRedaction = redactPiiText(event.transcript);
    this.piiRedactionsTotal += piiRedaction.matches.length;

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
          detail: verdict.detail,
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

    const newEpoch = this.beginAgentTurn(input.turnId, input.timestampMs + 20);
    return {
      turnId: input.turnId,
      epoch: newEpoch,
      redactedTranscript: piiRedaction.redactedText,
      piiRedaction,
      verdict,
      toolResult,
      agentReply,
      receipts,
    };
  }

  sessionSummary(): SessionSummary {
    const chain = this.ledger.verifyChain();
    return Object.freeze({
      callSid: this.callSid,
      streamSid: this.streamSid,
      state: this.bargeIn.state,
      generationEpoch: this.bargeIn.generationEpoch,
      bargeInEvents: this.bargeIn.events.length,
      bargeInP50LatencyMs: this.bargeIn.p50LatencyMs(),
      bargeInP95LatencyMs: this.bargeIn.p95LatencyMs(),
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
