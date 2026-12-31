/**
 * Live voice transcript & payload PII redaction engine.
 * Scrubs numeric, Unicode-obfuscated, and spoken/phonetic-digit SSNs, Luhn-verified
 * payment card PANs, CVV/OTP/PIN secrets, bank routing/account numbers, emails
 * (including spoken "dot / at" form), phone numbers, and dates of birth before
 * transcripts are logged, hashed into audit receipts, or forwarded to downstream tools.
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

function isValidUsSsnDigits(digits: string): boolean {
  if (digits.length !== 9 || !/^\d{9}$/.test(digits)) {
    return false;
  }
  const area = digits.slice(0, 3);
  const group = digits.slice(3, 5);
  const serial = digits.slice(5, 9);
  if (area === '000' || area === '666' || area.startsWith('9')) {
    return false;
  }
  return group !== '00' && serial !== '0000';
}

function isValidIban(raw: string): boolean {
  const compact = raw.replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) {
    return false;
  }
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

function findValidIbanPrefixEnd(raw: string): number {
  const parts = raw.split(/([\s-]+)/);
  // Test longest token prefix down to shortest so valid IBANs never swallow trailing prose words
  for (let endIdx = parts.length; endIdx >= 1; endIdx--) {
    if (endIdx % 2 === 0) continue; // skip trailing separator
    const prefix = parts.slice(0, endIdx).join('');
    const compactLen = prefix.replace(/[\s-]+/g, '').length;
    if (compactLen < 15) break;
    if (compactLen <= 34 && isValidIban(prefix)) {
      return prefix.length;
    }
  }
  return -1;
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

const INVISIBLE_CHARS_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;
const COMBINING_DIACRITICS_RE = /[\u0300-\u036f]/g;
const FULLWIDTH_DIGIT_RE = /[\uFF10-\uFF19]/g;
const PII_CONFUSABLE_MAP: Readonly<Record<string, string>> = {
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
const PII_CONFUSABLE_RE = new RegExp(`[${Object.keys(PII_CONFUSABLE_MAP).join('')}]`, 'g');
const DASH_SEP = '[-.\\s\\u2010-\\u2015\\u2212]';
const SSN_SEP = `(?:${DASH_SEP}|,\\s*)`;

const SSN_FORMATTED_RE = new RegExp(
  `\\b(?!000|666|9\\d\\d)\\d{3}${SSN_SEP}(?!00)\\d{2}${SSN_SEP}(?!0000)\\d{4}\\b`,
  'g',
);
const SSN_LABELED_RE = new RegExp(
  `\\b((?:(?:ssn|social\\s+security)(?:\\s*(?:number|num|no\\.?))?\\s*(?:is|:|#)?\\s*|(?:my\\s+)?social(?:\\s*(?:number|num|no\\.?))?\\s*(?:is|:|#)\\s*))(\\d{9}|\\d{3}${SSN_SEP}\\d{2}${SSN_SEP}\\d{4})\\b`,
  'gi',
);
const IBAN_LABELED_RE =
  /\b(iban\s*(?:number|num|no\.?|#)?\s*(?:is|:)?\s*)([A-Za-z]{2}\d{2}(?:[\s-]?(?:[A-Z0-9]{1,4}|\d+)){3,8})\b/gi;
const IBAN_CANDIDATE_RE = /\b[A-Za-z]{2}\d{2}(?:[\s-]?[A-Za-z0-9]){11,34}\b/g;
const CARD_CANDIDATE_RE = /(?<![A-Za-z0-9])\d(?:[ .,\u2010-\u2015\u2212/-]*\d){12,18}(?![A-Za-z0-9])/g;
const SECRET_CODE_RE =
  /\b((?:(?:cvv|cvc|pin|otp|passcode)(?:\s*(?:code|number|num|no\.?))?|security\s+code|one[- ]time\s+(?:code|passcode)|verification\s+code)\s*(?:is|:|#)?\s*)(\d(?:[\s-]*\d){2,7})\b/gi;
const BANK_ACCOUNT_RE =
  /\b((?:routing|aba|account|iban)\s*(?:number|num|no\.?|#)?\s*(?:is|:)?\s*)([A-Z]{0,2}\d(?:[\s-]*\d){7,16})\b/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SPOKEN_EMAIL_RE =
  /\b([A-Za-z0-9][A-Za-z0-9._-]*(?:\s+(?:dot|underscore|dash|hyphen|plus)\s+[A-Za-z0-9][A-Za-z0-9._-]*)*)\s+at\s+([A-Za-z0-9][A-Za-z0-9-]*(?:\s+(?:dot|dash|hyphen)\s+[A-Za-z0-9][A-Za-z0-9-]*)*\s+dot\s+[A-Za-z]{2,12})\b/gi;
const E164_PHONE_RE = /(?<![A-Za-z0-9_])\+[1-9]\d{6,14}\b/g;
const INTL_PHONE_RE =
  /(?<![A-Za-z0-9_])\+[1-9]\d{0,2}[-.\s\u2010-\u2015\u2212](?:\(\d{1,4}\)|\d{1,4})[-.\s\u2010-\u2015\u2212]\d{2,4}[-.\s\u2010-\u2015\u2212]\d{3,4}\b/g;
const PHONE_RE =
  /(?:\+?1[-.\s\u2010-\u2015\u2212]?)?(?:\(\d{3}\)[-.\s\u2010-\u2015\u2212]?\d{3}[-.\s\u2010-\u2015\u2212]?\d{4}|\b\d{3}[-.\s\u2010-\u2015\u2212]\d{3}[-.\s\u2010-\u2015\u2212]\d{4})\b/g;
const LABELED_PHONE_RE =
  /\b((?:call(?:\s+me)?(?:\s+back)?\s+(?:at|on)|(?:phone|mobile|cell|telephone)(?:\s+(?:number|num|no\.?))?|reach\s+me\s+(?:at|on))\s*(?:is|:|#)?\s*)(\+?1?\d{10})\b/gi;
const DOB_RE =
  /\b((?:dob|date\s+of\s+birth|born(?:\s+on)?)\s*(?:is|:)?\s*)(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})\b/gi;
const MONTH_NAMES =
  '(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
const DOB_MONTH_RE = new RegExp(
  `\\b((?:dob|date\\s+of\\s+birth|born(?:\\s+on)?)\\s*(?:is|:)?\\s*)(${MONTH_NAMES}\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{2,4}|\\d{1,2}(?:st|nd|rd|th)?\\s+(?:of\\s+)?${MONTH_NAMES},?\\s+\\d{2,4})\\b`,
  'gi',
);

const SINGLE_DIGIT_WORDS: Readonly<Record<string, string>> = {
  zero: '0',
  one: '1',
  two: '2',
  three: '3',
  four: '4',
  five: '5',
  six: '6',
  seven: '7',
  eight: '8',
  nine: '9',
  niner: '9',
};

const UNIT_DIGIT_VALUES: Readonly<Record<string, number>> = {
  one: 1,
  two: 2,
  three: 3,
  four: 4,
  five: 5,
  six: 6,
  seven: 7,
  eight: 8,
  nine: 9,
};

const TEEN_WORDS: Readonly<Record<string, string>> = {
  ten: '10',
  eleven: '11',
  twelve: '12',
  thirteen: '13',
  fourteen: '14',
  fifteen: '15',
  sixteen: '16',
  seventeen: '17',
  eighteen: '18',
  nineteen: '19',
};

const TENS_WORDS: Readonly<Record<string, number>> = {
  twenty: 20,
  thirty: 30,
  forty: 40,
  fifty: 50,
  sixty: 60,
  seventy: 70,
  eighty: 80,
  ninety: 90,
};

const REPEAT_MULTIPLIERS: Readonly<Record<string, number>> = {
  double: 2,
  triple: 3,
  quadruple: 4,
};

const SPOKEN_JOINER_RE = /^[\s.,;\-\/\u2010-\u2015\u2212]*$/;
const SPOKEN_SEPARATOR_WORDS = new Set([
  'dash',
  'hyphen',
  'slash',
  'dot',
  'space',
  'pause',
  'um',
  'uh',
  'uhm',
  'er',
  'hmm',
]);
const NON_PII_UNIT_SUFFIX_RE =
  /^\s*(?:dollars?|bucks?|usd|eur|euros?|gbp|pounds?|items?|minutes?|hours?|days?|weeks?|months?|years?|percent|%|bolts?|cups?|chairs?|shirts?|jackets?|questions?|orders?|deliveries|digits?)\b/i;

const SPOKEN_SSN_PREFIX_RE =
  /\b(?:(?:ssn|social\s+security)(?:\s*(?:number|num|no\.?))?\s*(?:is|:|#)?|(?:my\s+)?social(?:\s*(?:number|num|no\.?))?\s*(?:is|:|#))\s*$/i;
const SPOKEN_SECRET_PREFIX_RE =
  /\b(?:(?:cvv|cvc|pin|otp|passcode)(?:\s*(?:code|number|num|no\.?))?|security\s+code|one[- ]time\s+(?:code|passcode)|verification\s+code)\s*(?:is|:|#)?\s*$/i;
const SPOKEN_BANK_PREFIX_RE =
  /\b(?:routing|aba|account|iban)\s*(?:number|num|no\.?|#)?\s*(?:is|:)?\s*$/i;
const SPOKEN_PHONE_PREFIX_RE =
  /\b(?:call(?:\s+me)?(?:\s+back)?\s+(?:at|on)|phone(?:\s+number)?|reach\s+me\s+(?:at|on)|mobile(?:\s+number)?|cell(?:\s+number)?)\s*(?:is|:)?\s*$/i;
const SPOKEN_CARD_PREFIX_RE =
  /\b(?:card(?:\s+number)?|visa|mastercard|amex|american\s+express|discover|credit\s+card|debit\s+card)\s*(?:number|num|no\.?|#)?\s*(?:is|:)?\s*$/i;

interface RawToken {
  readonly raw: string;
  readonly lower: string;
  readonly start: number;
  readonly end: number;
}

interface ParsedDigitUnit {
  readonly digits: string;
  readonly start: number;
  readonly end: number;
  readonly nextTokenIdx: number;
  readonly isSpoken: boolean;
  readonly isAmbiguousOh: boolean;
}

function parseSingleDigitTarget(tok: RawToken): string | null {
  if (tok.lower in SINGLE_DIGIT_WORDS) {
    return SINGLE_DIGIT_WORDS[tok.lower];
  }
  if (tok.lower === 'oh' || tok.lower === 'o') {
    return '0';
  }
  if (/^[0-9]$/.test(tok.raw)) {
    return tok.raw;
  }
  return null;
}

function parseDigitUnitAt(text: string, tokens: readonly RawToken[], idx: number): ParsedDigitUnit | null {
  const tok = tokens[idx];
  if (!tok) return null;

  // Repeat multiplier: "double zero", "triple five", "quadruple 1"
  if (tok.lower in REPEAT_MULTIPLIERS) {
    const nextTok = tokens[idx + 1];
    if (nextTok && SPOKEN_JOINER_RE.test(text.slice(tok.end, nextTok.start))) {
      const targetDigit = parseSingleDigitTarget(nextTok);
      if (targetDigit !== null) {
        return {
          digits: targetDigit.repeat(REPEAT_MULTIPLIERS[tok.lower]),
          start: tok.start,
          end: nextTok.end,
          nextTokenIdx: idx + 2,
          isSpoken: true,
          isAmbiguousOh: false,
        };
      }
    }
    return null;
  }

  // Hyphenated compound tens like "forty-five"
  if (tok.lower.includes('-')) {
    const parts = tok.lower.split('-');
    if (parts.length === 2 && parts[0] in TENS_WORDS && parts[1] in UNIT_DIGIT_VALUES) {
      return {
        digits: String(TENS_WORDS[parts[0]] + UNIT_DIGIT_VALUES[parts[1]]),
        start: tok.start,
        end: tok.end,
        nextTokenIdx: idx + 1,
        isSpoken: true,
        isAmbiguousOh: false,
      };
    }
    return null;
  }

  // Tens + optional unit: "twenty three" -> "23", "forty" -> "40"
  if (tok.lower in TENS_WORDS) {
    const tensVal = TENS_WORDS[tok.lower];
    const nextTok = tokens[idx + 1];
    if (
      nextTok &&
      nextTok.lower in UNIT_DIGIT_VALUES &&
      SPOKEN_JOINER_RE.test(text.slice(tok.end, nextTok.start))
    ) {
      return {
        digits: String(tensVal + UNIT_DIGIT_VALUES[nextTok.lower]),
        start: tok.start,
        end: nextTok.end,
        nextTokenIdx: idx + 2,
        isSpoken: true,
        isAmbiguousOh: false,
      };
    }
    return {
      digits: String(tensVal),
      start: tok.start,
      end: tok.end,
      nextTokenIdx: idx + 1,
      isSpoken: true,
      isAmbiguousOh: false,
    };
  }

  if (tok.lower in TEEN_WORDS) {
    return {
      digits: TEEN_WORDS[tok.lower],
      start: tok.start,
      end: tok.end,
      nextTokenIdx: idx + 1,
      isSpoken: true,
      isAmbiguousOh: false,
    };
  }

  if (tok.lower in SINGLE_DIGIT_WORDS) {
    return {
      digits: SINGLE_DIGIT_WORDS[tok.lower],
      start: tok.start,
      end: tok.end,
      nextTokenIdx: idx + 1,
      isSpoken: true,
      isAmbiguousOh: false,
    };
  }

  if (tok.lower === 'oh' || tok.lower === 'o') {
    return {
      digits: '0',
      start: tok.start,
      end: tok.end,
      nextTokenIdx: idx + 1,
      isSpoken: true,
      isAmbiguousOh: true,
    };
  }

  if (/^\d+$/.test(tok.raw)) {
    return {
      digits: tok.raw,
      start: tok.start,
      end: tok.end,
      nextTokenIdx: idx + 1,
      isSpoken: false,
      isAmbiguousOh: false,
    };
  }

  return null;
}

interface SpokenReplacement {
  readonly start: number;
  readonly end: number;
  readonly category: PiiCategory;
  readonly tag: string;
}

function redactSpokenDigitPii(
  text: string,
  record: (category: PiiCategory, replacement: string, rawLen: number) => string,
): string {
  const tokens: RawToken[] = [];
  const tokenRe = /[A-Za-z]+(?:-[A-Za-z]+)?|\d+/g;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(text)) !== null) {
    tokens.push({
      raw: m[0],
      lower: m[0].toLowerCase(),
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  const replacements: SpokenReplacement[] = [];
  let idx = 0;

  while (idx < tokens.length) {
    const first = parseDigitUnitAt(text, tokens, idx);
    if (!first) {
      idx += 1;
      continue;
    }

    const prefix = text.slice(Math.max(0, first.start - 64), first.start);
    const hasExplicitLabel =
      SPOKEN_SSN_PREFIX_RE.test(prefix) ||
      SPOKEN_SECRET_PREFIX_RE.test(prefix) ||
      SPOKEN_BANK_PREFIX_RE.test(prefix) ||
      SPOKEN_PHONE_PREFIX_RE.test(prefix) ||
      SPOKEN_CARD_PREFIX_RE.test(prefix);

    const units: ParsedDigitUnit[] = [first];
    let cursor = first.nextTokenIdx;

    while (cursor < tokens.length) {
      const prev = units[units.length - 1];
      const nextRaw = tokens[cursor];
      if (!SPOKEN_JOINER_RE.test(text.slice(prev.end, nextRaw.start))) {
        break;
      }
      // Allow spoken separators ("dash", "hyphen", "slash", "dot", "space", "pause") between digit units
      if (SPOKEN_SEPARATOR_WORDS.has(nextRaw.lower)) {
        const afterSepRaw = tokens[cursor + 1];
        if (!afterSepRaw || !SPOKEN_JOINER_RE.test(text.slice(nextRaw.end, afterSepRaw.start))) {
          break;
        }
        const afterSepUnit = parseDigitUnitAt(text, tokens, cursor + 1);
        if (!afterSepUnit) {
          break;
        }
        units.push(afterSepUnit);
        cursor = afterSepUnit.nextTokenIdx;
        continue;
      }
      const nextUnit = parseDigitUnitAt(text, tokens, cursor);
      if (!nextUnit) {
        break;
      }
      units.push(nextUnit);
      cursor = nextUnit.nextTokenIdx;
    }

    idx = cursor;

    // Ignore isolated "oh" / "o" interjections (e.g., "Oh, I forgot...")
    if (units.length === 1 && units[0].isAmbiguousOh && !hasExplicitLabel) {
      continue;
    }

    // Only handle runs containing at least one spoken number word (pure numeric handled below)
    const hasSpoken = units.some((u) => u.isSpoken);
    if (!hasSpoken) {
      continue;
    }

    const digits = units.map((u) => u.digits).join('');
    const runStart = units[0].start;
    const runEnd = units[units.length - 1].end;
    const suffix = text.slice(runEnd, Math.min(text.length, runEnd + 32));

    if (!hasExplicitLabel && NON_PII_UNIT_SUFFIX_RE.test(suffix)) {
      continue;
    }

    let category: PiiCategory | null = null;
    let tag = '';

    if (SPOKEN_SSN_PREFIX_RE.test(prefix) && digits.length === 9) {
      category = 'SSN';
      tag = '[REDACTED_SSN]';
    } else if (SPOKEN_SECRET_PREFIX_RE.test(prefix) && digits.length >= 3 && digits.length <= 8) {
      category = 'SECRET_CODE';
      tag = '[REDACTED_SECRET_CODE]';
    } else if (SPOKEN_BANK_PREFIX_RE.test(prefix) && digits.length >= 8 && digits.length <= 17) {
      category = 'BANK_ACCOUNT';
      tag = '[REDACTED_BANK_ACCOUNT]';
    } else if (
      SPOKEN_PHONE_PREFIX_RE.test(prefix) &&
      (digits.length === 10 || (digits.length === 11 && digits.startsWith('1')))
    ) {
      category = 'PHONE';
      tag = '[REDACTED_PHONE]';
    } else if (digits.length >= 13 && digits.length <= 19 && luhnCheck(digits)) {
      category = 'PAYMENT_CARD';
      tag = '[REDACTED_CARD]';
    } else if (
      digits.length === 10 &&
      units.length >= 4 &&
      /^[2-9]\d{2}[2-9]\d{6}$/.test(digits)
    ) {
      category = 'PHONE';
      tag = '[REDACTED_PHONE]';
    } else if (digits.length === 9 && units.length >= 4 && isValidUsSsnDigits(digits)) {
      category = 'SSN';
      tag = '[REDACTED_SSN]';
    }

    if (category) {
      replacements.push({ start: runStart, end: runEnd, category, tag });
    }
  }

  if (replacements.length === 0) {
    return text;
  }

  let out = '';
  let lastPos = 0;
  for (const rep of replacements) {
    out += text.slice(lastPos, rep.start);
    out += record(rep.category, rep.tag, rep.end - rep.start);
    lastPos = rep.end;
  }
  out += text.slice(lastPos);
  return out;
}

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

  // Normalize NFKC (folds Mathematical Bold/Double-Struck/Monospace/Fullwidth digits & symbols),
  // strip zero-width/invisible obfuscation chars, and fold any residual fullwidth digits.
  const baseNormalized = input
    .normalize('NFKC')
    .replace(INVISIBLE_CHARS_RE, '')
    .replace(FULLWIDTH_DIGIT_RE, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0xfee0));

  // Build scan text that also strips combining diacritics and folds Cyrillic/Greek homoglyphs
  // so obfuscated cards/CVVs/emails cannot evade detection while benign accented prose is preserved.
  let text = baseNormalized
    .normalize('NFD')
    .replace(COMBINING_DIACRITICS_RE, '')
    .replace(PII_CONFUSABLE_RE, (ch) => PII_CONFUSABLE_MAP[ch] ?? ch);

  // 0. Spoken / phonetic-number PII (cards, SSNs, CVV/PIN/OTP, bank routing, phone numbers)
  text = redactSpokenDigitPii(text, record);

  // 1. Labeled SSN (including contiguous 9-digit form when preceded by SSN/social security)
  text = text.replace(SSN_LABELED_RE, (_full, prefix: string, secret: string) => {
    return `${prefix}${record('SSN', '[REDACTED_SSN]', secret.length)}`;
  });

  // 2. Formatted US SSN (NNN-NN-NNNN, NNN NN NNNN, NNN.NN.NNNN, or Unicode dashes)
  text = text.replace(SSN_FORMATTED_RE, (raw) => record('SSN', '[REDACTED_SSN]', raw.length));

  // 2b. International Bank Account Numbers (ISO-13616 mod-97 validated standalone or labeled)
  text = text.replace(IBAN_CANDIDATE_RE, (raw) => {
    const prefixEnd = findValidIbanPrefixEnd(raw);
    if (prefixEnd > 0) {
      const ibanSlice = raw.slice(0, prefixEnd);
      return `${record('BANK_ACCOUNT', '[REDACTED_BANK_ACCOUNT]', ibanSlice.length)}${raw.slice(prefixEnd)}`;
    }
    return raw;
  });
  text = text.replace(IBAN_LABELED_RE, (_full, prefix: string, iban: string) => {
    const compact = iban.replace(/[\s-]+/g, '');
    if (compact.length >= 15 && compact.length <= 34) {
      return `${prefix}${record('BANK_ACCOUNT', '[REDACTED_BANK_ACCOUNT]', iban.length)}`;
    }
    return _full;
  });

  // 3. Payment card PAN (13-19 digits with spaces, hyphens, dots, commas, or slashes passing Luhn)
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

  // 6. Email addresses (standard and spoken "user dot name at domain dot org")
  text = text.replace(EMAIL_RE, (raw) => record('EMAIL', '[REDACTED_EMAIL]', raw.length));
  text = text.replace(SPOKEN_EMAIL_RE, (raw) => record('EMAIL', '[REDACTED_EMAIL]', raw.length));

  // 7. Dates of birth (numeric and month-name forms when explicitly labeled)
  text = text.replace(DOB_RE, (_full, prefix: string, dob: string) => {
    return `${prefix}${record('DOB', '[REDACTED_DOB]', dob.length)}`;
  });
  text = text.replace(DOB_MONTH_RE, (_full, prefix: string, dob: string) => {
    return `${prefix}${record('DOB', '[REDACTED_DOB]', dob.length)}`;
  });

  // 8. Phone numbers (labeled contiguous, formatted US/compact, formatted international, and E.164)
  text = text.replace(LABELED_PHONE_RE, (_full, prefix: string, phone: string) => {
    return `${prefix}${record('PHONE', '[REDACTED_PHONE]', phone.length)}`;
  });
  text = text.replace(PHONE_RE, (raw) => record('PHONE', '[REDACTED_PHONE]', raw.length));
  text = text.replace(INTL_PHONE_RE, (raw) => record('PHONE', '[REDACTED_PHONE]', raw.length));
  text = text.replace(E164_PHONE_RE, (raw) => record('PHONE', '[REDACTED_PHONE]', raw.length));

  return {
    redactedText: matches.length > 0 ? text : baseNormalized,
    piiDetected: matches.length > 0,
    matches: Object.freeze(matches),
    countsByCategory: Object.freeze(counts),
  };
}

interface DigitRunSpan {
  readonly digits: string;
  readonly start: number;
  readonly end: number;
  readonly unitCount: number;
  readonly hasSpoken: boolean;
  readonly rawSlice: string;
}

function extractDigitRunSpans(text: string): DigitRunSpan[] {
  const tokens: RawToken[] = [];
  const tokenRe = /[A-Za-z]+(?:-[A-Za-z]+)?|\d+/g;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(text)) !== null) {
    tokens.push({
      raw: m[0],
      lower: m[0].toLowerCase(),
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  const spans: DigitRunSpan[] = [];
  let idx = 0;
  while (idx < tokens.length) {
    const first = parseDigitUnitAt(text, tokens, idx);
    if (!first) {
      idx += 1;
      continue;
    }
    const units: ParsedDigitUnit[] = [first];
    let cursor = first.nextTokenIdx;
    while (cursor < tokens.length) {
      const prev = units[units.length - 1];
      const nextRaw = tokens[cursor];
      if (!SPOKEN_JOINER_RE.test(text.slice(prev.end, nextRaw.start))) {
        break;
      }
      if (SPOKEN_SEPARATOR_WORDS.has(nextRaw.lower)) {
        const afterSepRaw = tokens[cursor + 1];
        if (!afterSepRaw || !SPOKEN_JOINER_RE.test(text.slice(nextRaw.end, afterSepRaw.start))) {
          break;
        }
        const afterSepUnit = parseDigitUnitAt(text, tokens, cursor + 1);
        if (!afterSepUnit) {
          break;
        }
        units.push(afterSepUnit);
        cursor = afterSepUnit.nextTokenIdx;
        continue;
      }
      const nextUnit = parseDigitUnitAt(text, tokens, cursor);
      if (!nextUnit) {
        break;
      }
      units.push(nextUnit);
      cursor = nextUnit.nextTokenIdx;
    }
    idx = cursor;
    if (units.length === 1 && units[0].isAmbiguousOh) {
      continue;
    }
    const start = units[0].start;
    const end = units[units.length - 1].end;
    const suffix = text.slice(end, Math.min(text.length, end + 24));
    const prefix = text.slice(Math.max(0, start - 16), start);
    if (/\bORD-$/i.test(prefix) || NON_PII_UNIT_SUFFIX_RE.test(suffix)) {
      continue;
    }
    spans.push({
      digits: units.map((u) => u.digits).join(''),
      start,
      end,
      unitCount: units.length,
      hasSpoken: units.some((u) => u.isSpoken),
      rawSlice: text.slice(start, end),
    });
  }
  return spans;
}

const CROSS_TURN_SSN_LABEL_RE = /\b(?:ssn|social(?:\s+security)?)\b/i;
const CROSS_TURN_PHONE_LABEL_RE = /\b(?:phone|mobile|cell|telephone|call\s+me|reach\s+me)\b/i;
const CROSS_TURN_BANK_LABEL_RE = /\b(?:routing|aba|account|iban)\b/i;
const CROSS_TURN_SECRET_LABEL_RE = /\b(?:cvv|cvc|pin|otp|passcode|security\s+code|verification\s+code)\b/i;

/**
 * Redact both single-turn PII and PII fragments split across consecutive caller turns
 * (e.g., Turn 1 "123-45" followed by Turn 2 "6789", or spoken/card fragments split across turns).
 */
export function redactCrossTurnPii(
  previousTurnsRaw: readonly string[],
  currentTranscript: string,
): PiiRedactionResult {
  const base = redactPiiText(currentTranscript);
  if (!currentTranscript || previousTurnsRaw.length === 0) {
    return base;
  }

  const normalizedCurrent = base.redactedText;
  const currSpans = extractDigitRunSpans(normalizedCurrent);
  if (currSpans.length === 0) {
    return base;
  }

  const recentPrev = previousTurnsRaw.slice(-3);
  const normalizedPrevTurns = recentPrev.map((t) =>
    t
      .normalize('NFKC')
      .normalize('NFD')
      .replace(COMBINING_DIACRITICS_RE, '')
      .replace(INVISIBLE_CHARS_RE, '')
      .replace(FULLWIDTH_DIGIT_RE, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0xfee0))
      .replace(PII_CONFUSABLE_RE, (ch) => PII_CONFUSABLE_MAP[ch] ?? ch),
  );
  const prevCombined = normalizedPrevTurns.join(' ');
  const prevSpans = extractDigitRunSpans(prevCombined);
  if (prevSpans.length === 0) {
    return base;
  }

  const prevHasSsnLabel = CROSS_TURN_SSN_LABEL_RE.test(prevCombined);
  const prevHasPhoneLabel = CROSS_TURN_PHONE_LABEL_RE.test(prevCombined);
  const prevHasBankLabel = CROSS_TURN_BANK_LABEL_RE.test(prevCombined);
  const prevHasSecretLabel = CROSS_TURN_SECRET_LABEL_RE.test(prevCombined);

  const maxSuffixSpans = Math.min(3, prevSpans.length);
  let matchedCurrSpan: DigitRunSpan | null = null;
  let crossCategory: PiiCategory | null = null;
  let crossTag = '';

  outer: for (const currSpan of currSpans) {
    for (let suffixLen = maxSuffixSpans; suffixLen >= 1; suffixLen--) {
      const windowSpans = prevSpans.slice(-suffixLen);
      const prevDigits = windowSpans.map((s) => s.digits).join('');
      const lastPrevSpan = windowSpans[windowSpans.length - 1];
      const combinedDigits = `${prevDigits}${currSpan.digits}`;

      const looksLikeSplitSsn =
        combinedDigits.length === 9 &&
        isValidUsSsnDigits(combinedDigits) &&
        (prevHasSsnLabel ||
          /^\d{3}[-.,\s]\d{2}$/.test(lastPrevSpan.rawSlice.trim()) ||
          (lastPrevSpan.hasSpoken &&
            currSpan.hasSpoken &&
            lastPrevSpan.unitCount >= 2 &&
            currSpan.unitCount >= 2));

      if (looksLikeSplitSsn) {
        crossCategory = 'SSN';
        crossTag = '[REDACTED_SSN]';
        matchedCurrSpan = currSpan;
        break outer;
      }
      if (
        combinedDigits.length >= 13 &&
        combinedDigits.length <= 19 &&
        prevDigits.length >= 4 &&
        currSpan.digits.length >= 4 &&
        luhnCheck(combinedDigits)
      ) {
        crossCategory = 'PAYMENT_CARD';
        crossTag = '[REDACTED_CARD]';
        matchedCurrSpan = currSpan;
        break outer;
      }
      if (
        prevHasPhoneLabel &&
        (combinedDigits.length === 10 || (combinedDigits.length === 11 && combinedDigits.startsWith('1')))
      ) {
        crossCategory = 'PHONE';
        crossTag = '[REDACTED_PHONE]';
        matchedCurrSpan = currSpan;
        break outer;
      }
      if (prevHasBankLabel && combinedDigits.length >= 8 && combinedDigits.length <= 17) {
        crossCategory = 'BANK_ACCOUNT';
        crossTag = '[REDACTED_BANK_ACCOUNT]';
        matchedCurrSpan = currSpan;
        break outer;
      }
      if (prevHasSecretLabel && combinedDigits.length >= 3 && combinedDigits.length <= 8) {
        crossCategory = 'SECRET_CODE';
        crossTag = '[REDACTED_SECRET_CODE]';
        matchedCurrSpan = currSpan;
        break outer;
      }
    }
  }

  if (!crossCategory || !matchedCurrSpan) {
    return base;
  }

  const updatedText =
    normalizedCurrent.slice(0, matchedCurrSpan.start) +
    crossTag +
    normalizedCurrent.slice(matchedCurrSpan.end);
  const counts: Record<PiiCategory, number> = { ...base.countsByCategory };
  counts[crossCategory] += 1;
  const matches: PiiRedactionMatch[] = [
    ...base.matches,
    {
      category: crossCategory,
      replacement: crossTag,
      length: matchedCurrSpan.end - matchedCurrSpan.start,
    },
  ];
  return {
    redactedText: updatedText,
    piiDetected: true,
    matches: Object.freeze(matches),
    countsByCategory: Object.freeze(counts),
  };
}

const MAX_REDACT_DEPTH = 32;

/**
 * Recursively redact any string values inside a plain JSON object/array for safe logging.
 * Guards against circular references and excessive nesting depth.
 */
export function redactPiiObject<T>(value: T): { redacted: T; piiCount: number } {
  let piiCount = 0;
  const active = new WeakSet<object>();

  const walk = (node: unknown, depth: number): unknown => {
    if (depth > MAX_REDACT_DEPTH) {
      return '[MAX_DEPTH_TRUNCATED]';
    }
    if (typeof node === 'string') {
      const res = redactPiiText(node);
      piiCount += res.matches.length;
      return res.redactedText;
    }
    if (node !== null && typeof node === 'object') {
      if (active.has(node)) {
        return '[CIRCULAR_REF]';
      }
      active.add(node);
      try {
        if (Array.isArray(node)) {
          return node.map((item) => walk(item, depth + 1));
        }
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          out[k] = walk(v, depth + 1);
        }
        return out;
      } finally {
        active.delete(node);
      }
    }
    return node;
  };

  return { redacted: walk(value, 0) as T, piiCount };
}
