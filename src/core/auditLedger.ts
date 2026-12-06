import { assertFiniteNumber, validateExactId } from './config.js';
import { canonicalJsonBytes, canonicalJsonString, sha256Hex } from './crypto.js';

export const GENESIS_HASH = '0'.repeat(64);

export interface AuditReceipt {
  readonly receiptId: string;
  readonly sequence: number;
  readonly callSid: string;
  readonly turnId: string;
  readonly eventType: string;
  readonly timestampMs: number;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly prevHash: string;
  readonly receiptHash: string;
}

export interface AuditVerificationResult {
  readonly valid: boolean;
  readonly reason: string;
  readonly checkedCount: number;
  readonly failedSequence?: number;
}

export interface AuditExportBundle {
  readonly schemaVersion: 'voiceguard.audit.v1';
  readonly callSid: string;
  readonly headHash: string;
  readonly receiptCount: number;
  readonly chainValid: boolean;
  readonly verificationMessage: string;
  readonly receipts: readonly AuditReceipt[];
}

function deepCloneJson<T>(value: T): T {
  return JSON.parse(canonicalJsonString(value)) as T;
}

function normalizeTimestamp(timestampMs: number): number {
  const num = assertFiniteNumber(timestampMs, 'timestampMs');
  if (num < 0) {
    throw new RangeError('timestampMs must be non-negative');
  }
  return Object.is(num, -0) ? 0 : Number(num.toFixed(6));
}

export function computeReceiptHash(params: {
  receiptId: string;
  sequence: number;
  callSid: string;
  turnId: string;
  eventType: string;
  timestampMs: number;
  payload: Readonly<Record<string, unknown>>;
  prevHash: string;
}): string {
  const body = {
    receipt_id: params.receiptId,
    sequence: params.sequence,
    call_sid: params.callSid,
    turn_id: params.turnId,
    event_type: params.eventType,
    timestamp_ms: normalizeTimestamp(params.timestampMs),
    payload: params.payload,
    prev_hash: params.prevHash,
  };
  return sha256Hex(canonicalJsonBytes(body));
}

/**
 * Append-only SHA-256 hash-chained ledger of call stream lifecycle, barge-in events,
 * PII-redacted transcripts, and fail-closed tool-call firewall decisions.
 */
export class AuditLedger {
  readonly callSid: string;
  private readonly _receipts: AuditReceipt[] = [];
  private readonly _seenIds = new Set<string>();

  constructor(callSid: string) {
    this.callSid = validateExactId(callSid, 'callSid');
  }

  get receipts(): readonly AuditReceipt[] {
    return this._receipts.map((r) => ({
      ...r,
      payload: deepCloneJson(r.payload),
    }));
  }

  get headHash(): string {
    return this._receipts.length > 0
      ? this._receipts[this._receipts.length - 1].receiptHash
      : GENESIS_HASH;
  }

  get size(): number {
    return this._receipts.length;
  }

  append(input: {
    receiptId: string;
    turnId: string;
    eventType: string;
    timestampMs: number;
    payload: Readonly<Record<string, unknown>>;
  }): AuditReceipt {
    const cleanId = validateExactId(input.receiptId, 'receiptId');
    const cleanTurn = validateExactId(input.turnId, 'turnId');
    const cleanType = validateExactId(input.eventType, 'eventType');

    if (this._seenIds.has(cleanId)) {
      throw new RangeError(`Duplicate receiptId '${cleanId}'`);
    }

    const ts = normalizeTimestamp(input.timestampMs);
    const payloadCopy = deepCloneJson(input.payload);
    const sequence = this._receipts.length;
    const prevHash = this.headHash;

    const receiptHash = computeReceiptHash({
      receiptId: cleanId,
      sequence,
      callSid: this.callSid,
      turnId: cleanTurn,
      eventType: cleanType,
      timestampMs: ts,
      payload: payloadCopy,
      prevHash,
    });

    const receipt: AuditReceipt = Object.freeze({
      receiptId: cleanId,
      sequence,
      callSid: this.callSid,
      turnId: cleanTurn,
      eventType: cleanType,
      timestampMs: ts,
      payload: Object.freeze(payloadCopy),
      prevHash,
      receiptHash,
    });

    this._receipts.push(receipt);
    this._seenIds.add(cleanId);
    return receipt;
  }

  /**
   * Verify cryptographic linkage, sequence continuity, callSid binding, and SHA-256 digests.
   */
  verifyChain(): AuditVerificationResult {
    let expectedPrev = GENESIS_HASH;
    const seen = new Set<string>();

    for (let expectedSeq = 0; expectedSeq < this._receipts.length; expectedSeq++) {
      const receipt = this._receipts[expectedSeq];
      if (receipt.sequence !== expectedSeq) {
        return {
          valid: false,
          reason: `Sequence mismatch at index ${expectedSeq}: got ${receipt.sequence}`,
          checkedCount: expectedSeq,
          failedSequence: expectedSeq,
        };
      }
      if (receipt.callSid !== this.callSid) {
        return {
          valid: false,
          reason: `Call SID mismatch at sequence ${expectedSeq}: got '${receipt.callSid}'`,
          checkedCount: expectedSeq,
          failedSequence: expectedSeq,
        };
      }
      if (seen.has(receipt.receiptId)) {
        return {
          valid: false,
          reason: `Duplicate receiptId '${receipt.receiptId}' at sequence ${expectedSeq}`,
          checkedCount: expectedSeq,
          failedSequence: expectedSeq,
        };
      }
      seen.add(receipt.receiptId);

      if (receipt.prevHash !== expectedPrev) {
        return {
          valid: false,
          reason: `Broken prev_hash chain at sequence ${expectedSeq} (${receipt.receiptId})`,
          checkedCount: expectedSeq,
          failedSequence: expectedSeq,
        };
      }

      const recomputed = computeReceiptHash({
        receiptId: receipt.receiptId,
        sequence: receipt.sequence,
        callSid: receipt.callSid,
        turnId: receipt.turnId,
        eventType: receipt.eventType,
        timestampMs: receipt.timestampMs,
        payload: receipt.payload,
        prevHash: receipt.prevHash,
      });

      if (recomputed !== receipt.receiptHash) {
        return {
          valid: false,
          reason: `Tampered receipt_hash at sequence ${expectedSeq} (${receipt.receiptId})`,
          checkedCount: expectedSeq,
          failedSequence: expectedSeq,
        };
      }
      expectedPrev = receipt.receiptHash;
    }

    return {
      valid: true,
      reason: 'OK',
      checkedCount: this._receipts.length,
    };
  }

  exportJsonl(): string {
    return this._receipts
      .map((r) =>
        canonicalJsonString({
          receipt_id: r.receiptId,
          sequence: r.sequence,
          call_sid: r.callSid,
          turn_id: r.turnId,
          event_type: r.eventType,
          timestamp_ms: r.timestampMs,
          payload: r.payload,
          prev_hash: r.prevHash,
          receipt_hash: r.receiptHash,
        }),
      )
      .join('\n');
  }

  exportBundle(): AuditExportBundle {
    const verification = this.verifyChain();
    return {
      schemaVersion: 'voiceguard.audit.v1',
      callSid: this.callSid,
      headHash: this.headHash,
      receiptCount: this._receipts.length,
      chainValid: verification.valid,
      verificationMessage: verification.reason,
      receipts: this.receipts,
    };
  }

  /**
   * Reconstruct an AuditLedger from canonical JSONL for offline cryptographic verification.
   */
  static fromJsonl(callSid: string, content: string): AuditLedger {
    const ledger = new AuditLedger(callSid);
    if (!content.trim()) {
      return ledger;
    }

    const requiredKeys = [
      'receipt_id',
      'sequence',
      'call_sid',
      'turn_id',
      'event_type',
      'timestamp_ms',
      'payload',
      'prev_hash',
      'receipt_hash',
    ];

    const lines = content.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const rawLine = lines[idx].trim();
      if (!rawLine) continue;
      const lineNo = idx + 1;

      const data = JSON.parse(rawLine) as unknown;
      if (data === null || typeof data !== 'object' || Array.isArray(data)) {
        throw new RangeError(`Line ${lineNo} is not a JSON object`);
      }
      const record = data as Record<string, unknown>;
      const missing = requiredKeys.filter((k) => !Object.prototype.hasOwnProperty.call(record, k));
      if (missing.length > 0) {
        throw new RangeError(`Line ${lineNo} missing required fields: ${missing.join(', ')}`);
      }

      const seq = record['sequence'];
      if (typeof seq !== 'number' || !Number.isSafeInteger(seq)) {
        throw new RangeError(`Line ${lineNo} sequence must be an integer`);
      }
      const ts = record['timestamp_ms'];
      if (typeof ts !== 'number' || !Number.isFinite(ts) || ts < 0) {
        throw new RangeError(`Line ${lineNo} timestamp_ms must be a finite non-negative number`);
      }
      const payload = record['payload'];
      if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
        throw new RangeError(`Line ${lineNo} payload must be a JSON object`);
      }

      const receipt: AuditReceipt = Object.freeze({
        receiptId: validateExactId(record['receipt_id'], 'receipt_id'),
        sequence: seq,
        callSid: validateExactId(record['call_sid'], 'call_sid'),
        turnId: validateExactId(record['turn_id'], 'turn_id'),
        eventType: validateExactId(record['event_type'], 'event_type'),
        timestampMs: normalizeTimestamp(ts),
        payload: Object.freeze(deepCloneJson(payload as Record<string, unknown>)),
        prevHash: String(record['prev_hash']),
        receiptHash: String(record['receipt_hash']),
      });

      ledger._receipts.push(receipt);
      ledger._seenIds.add(receipt.receiptId);
    }

    return ledger;
  }
}
