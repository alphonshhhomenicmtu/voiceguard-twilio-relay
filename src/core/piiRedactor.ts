/**
 * Live voice transcript & payload PII redaction engine.
 * Scrubs SSNs, payment card PANs (Luhn-verified), CVV/OTP/PIN secrets,
 * bank routing/account numbers, emails, phone numbers, and dates of birth
 * before transcripts are logged, hashed into audit receipts, or forwarded to downstream tools.
 */

export type PiiCategory =
  | 'SSN'
  | 'PAYMENT_CARD'
  | 'SECRET_CODE'
  | 'BANK_ACCOUNT'
  | 'EMAIL'
  | 'PHONE'
  | 'DOB';

export interface PiiRedactionMatch {
  readonly category: PiiCategory;
  readonly replacement: string;
  readonly length: number;
}

export interface PiiRedactionResult {
  readonly redactedText: string;
  readonly piiDetected: boolean;
  readonly matches: readonly PiiRedactionMatch[];
  readonly countsByCategory: Readonly<Record<PiiCategory, number>>;
}

function luhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9) {
      return false;
    }
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const EMPTY_COUNTS: Record<PiiCategory, number> = {
  SSN: 0,
  PAYMENT_CARD: 0,
  SECRET_CODE: 0,
  BANK_ACCOUNT: 0,
  EMAIL: 0,
  PHONE: 0,
  DOB: 0,
};

const SSN_FORMATTED_RE = /\b(?!000|666|9\d\d)\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}\b/g;
const SSN_LABELED_RE =
  /\b((?:ssn|social\s+security(?:\s+number)?)\s*(?:is|:|#)?\s*)(\d{9}|\d{3}[-\s]\d{2}[-\s]\d{4})\b/gi;
const CARD_CANDIDATE_RE = /\b\d(?:[ -]?\d){12,18}\b/g;
const SECRET_CODE_RE =
  /\b((?:cvv|cvc|security\s+code|pin|otp|one[- ]time\s+(?:code|passcode)|verification\s+code|passcode)\s*(?:is|:|#)?\s*)(\d{3,8})\b/gi;
const BANK_ACCOUNT_RE =
  /\b((?:routing|aba|account|iban)\s*(?:number|num|no\.?|#)?\s*(?:is|:)?\s*)([A-Z]{0,2}\d{8,17})\b/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_RE = /(?:\+1[-.\s]?)?(?:\(\d{3}\)|\b\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g;
const DOB_RE =
  /\b((?:dob|date\s+of\s+birth|born(?:\s+on)?)\s*(?:is|:)?\s*)(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})\b/gi;

/**
 * Redact sensitive PII from live caller or agent transcripts without retaining raw values.
 */
export function redactPiiText(input: string): PiiRedactionResult {
  if (!input) {
    return {
      redactedText: '',
      piiDetected: false,
      matches: [],
      countsByCategory: { ...EMPTY_COUNTS },
    };
  }

  const matches: PiiRedactionMatch[] = [];
  const counts: Record<PiiCategory, number> = { ...EMPTY_COUNTS };

  const record = (category: PiiCategory, replacement: string, rawLen: number): string => {
    counts[category] += 1;
    matches.push({ category, replacement, length: rawLen });
    return replacement;
  };

  let text = input;

  // 1. Labeled SSN (including contiguous 9-digit form when preceded by SSN/social security)
  text = text.replace(SSN_LABELED_RE, (_full, prefix: string, secret: string) => {
    return `${prefix}${record('SSN', '[REDACTED_SSN]', secret.length)}`;
  });

  // 2. Formatted US SSN (NNN-NN-NNNN or NNN NN NNNN)
  text = text.replace(SSN_FORMATTED_RE, (raw) => record('SSN', '[REDACTED_SSN]', raw.length));

  // 3. Payment card PAN (13-19 digits that satisfy Luhn check)
  text = text.replace(CARD_CANDIDATE_RE, (raw) => {
    const digits = raw.replace(/\D/g, '');
    if (luhnCheck(digits)) {
      return record('PAYMENT_CARD', '[REDACTED_CARD]', raw.length);
    }
    return raw;
  });

  // 4. CVV / PIN / OTP / verification codes
  text = text.replace(SECRET_CODE_RE, (_full, prefix: string, code: string) => {
    return `${prefix}${record('SECRET_CODE', '[REDACTED_SECRET_CODE]', code.length)}`;
  });

  // 5. Bank routing and account numbers
  text = text.replace(BANK_ACCOUNT_RE, (_full, prefix: string, acct: string) => {
    return `${prefix}${record('BANK_ACCOUNT', '[REDACTED_BANK_ACCOUNT]', acct.length)}`;
  });

  // 6. Email addresses
  text = text.replace(EMAIL_RE, (raw) => record('EMAIL', '[REDACTED_EMAIL]', raw.length));

  // 7. Dates of birth (when explicitly labeled)
  text = text.replace(DOB_RE, (_full, prefix: string, dob: string) => {
    return `${prefix}${record('DOB', '[REDACTED_DOB]', dob.length)}`;
  });

  // 8. Phone numbers
  text = text.replace(PHONE_RE, (raw) => record('PHONE', '[REDACTED_PHONE]', raw.length));

  return {
    redactedText: text,
    piiDetected: matches.length > 0,
    matches: Object.freeze(matches),
    countsByCategory: Object.freeze(counts),
  };
}

/**
 * Recursively redact any string values inside a plain JSON object/array for safe logging.
 */
export function redactPiiObject<T>(value: T): { redacted: T; piiCount: number } {
  let piiCount = 0;

  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') {
      const res = redactPiiText(node);
      piiCount += res.matches.length;
      return res.redactedText;
    }
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (node !== null && typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return node;
  };

  return { redacted: walk(value) as T, piiCount };
}
