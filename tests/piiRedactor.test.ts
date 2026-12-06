import { describe, expect, it } from 'vitest';
import { redactPiiObject, redactPiiText } from '../src/core/piiRedactor.js';

describe('Live Transcript & Payload PII Redactor', () => {
  it('redacts formatted and labeled SSNs', () => {
    const r1 = redactPiiText('My SSN is 123-45-6789 for verification.');
    expect(r1.piiDetected).toBe(true);
    expect(r1.redactedText).toBe('My SSN is [REDACTED_SSN] for verification.');
    expect(r1.countsByCategory.SSN).toBe(1);

    const r2 = redactPiiText('Social security number 987654321.');
    expect(r2.redactedText).toBe('Social security number [REDACTED_SSN].');
    expect(r2.countsByCategory.SSN).toBe(1);
  });

  it('redacts Luhn-valid payment cards while preserving non-Luhn reference numbers', () => {
    const card = redactPiiText('Charge card 4111-1111-1111-1111 please.');
    expect(card.redactedText).toBe('Charge card [REDACTED_CARD] please.');
    expect(card.countsByCategory.PAYMENT_CARD).toBe(1);

    // 14 digits failing Luhn checksum should not be falsely scrubbed
    const ref = redactPiiText('Tracking reference 12345678901234 arrived.');
    expect(ref.redactedText).toBe('Tracking reference 12345678901234 arrived.');
    expect(ref.countsByCategory.PAYMENT_CARD).toBe(0);
  });

  it('redacts CVV, OTP, and PIN secret codes', () => {
    const res = redactPiiText('My CVV is 482 and one-time code 849201 and PIN 4419.');
    expect(res.redactedText).toBe(
      'My CVV is [REDACTED_SECRET_CODE] and one-time code [REDACTED_SECRET_CODE] and PIN [REDACTED_SECRET_CODE].',
    );
    expect(res.countsByCategory.SECRET_CODE).toBe(3);
  });

  it('redacts bank routing and account numbers', () => {
    const res = redactPiiText('Routing number 021000021 and account number 987654321012.');
    expect(res.redactedText).toBe(
      'Routing number [REDACTED_BANK_ACCOUNT] and account number [REDACTED_BANK_ACCOUNT].',
    );
    expect(res.countsByCategory.BANK_ACCOUNT).toBe(2);
  });

  it('redacts emails, phone numbers, and labeled dates of birth', () => {
    const res = redactPiiText(
      'Email alice.smith@example.org or call (415) 555-0199; DOB 04/12/1988.',
    );
    expect(res.redactedText).toBe(
      'Email [REDACTED_EMAIL] or call [REDACTED_PHONE]; DOB [REDACTED_DOB].',
    );
    expect(res.countsByCategory.EMAIL).toBe(1);
    expect(res.countsByCategory.PHONE).toBe(1);
    expect(res.countsByCategory.DOB).toBe(1);
  });

  it('preserves clean order IDs and safe dollar figures', () => {
    const text = 'Please refund $45.00 USD for order ORD-9001.';
    const res = redactPiiText(text);
    expect(res.piiDetected).toBe(false);
    expect(res.redactedText).toBe(text);
  });

  it('recursively scrubs nested objects and arrays', () => {
    const { redacted, piiCount } = redactPiiObject({
      note: 'Caller SSN 123-45-6789',
      nested: [{ email: 'ops@bank.example.com' }],
      amount: 45,
    });
    expect(piiCount).toBe(2);
    expect(redacted.note).toBe('Caller SSN [REDACTED_SSN]');
    expect(redacted.nested[0].email).toBe('[REDACTED_EMAIL]');
    expect(redacted.amount).toBe(45);
  });
});
