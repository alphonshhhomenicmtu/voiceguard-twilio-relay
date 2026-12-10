export declare const DEFAULT_CLOUD_RUN_URL: string;
export declare const TWILIO_API_BASE: string;

export declare function redactSecret(value: string, prefixLen?: number, suffixLen?: number): string;

export declare function computeTwilioSignature(
  authToken: string,
  url: string,
  formParams?: Record<string, string | string[]>,
): string;

export interface ValidatedTwilioConfig {
  dryRun: boolean;
  accountSid: string;
  authToken: string;
  phoneNumber: string;
  baseUrl: string;
  voiceWebhookUrl: string;
  mediaStreamWebhookUrl: string;
}

export declare function validateTwilioEnv(
  env?: Record<string, string | undefined>,
  options?: { dryRun?: boolean; urlOverride?: string },
): ValidatedTwilioConfig;

export declare function buildTwilioWebhookPlan(input: {
  accountSid: string;
  phoneNumber: string;
  voiceWebhookUrl: string;
  twilioApiBase?: string;
}): {
  lookupUrl: string;
  redactedLookupUrl: string;
  buildUpdateUrl: (phoneNumberSid: string) => string;
  redactedUpdateUrlTemplate: string;
  updateForm: { VoiceUrl: string; VoiceMethod: string };
};

export declare function bindTwilioVoiceWebhook(input: {
  accountSid: string;
  authToken: string;
  phoneNumber: string;
  voiceWebhookUrl: string;
  dryRun?: boolean;
  skipBind?: boolean;
  twilioApiBase?: string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>>;

export declare function extractTwimlWebSocketUrl(xml: string, expectedTag: string): string;

export declare function buildSyntheticLoudMulawFrameB64(sampleCount?: number): string;

export declare function assertNoSecretLeak(serializedReceipt: string, secrets?: string[]): void;

export declare function parseCliArgs(argv: string[]): {
  dryRun: boolean;
  skipBind: boolean;
  urlOverride: string;
  receiptOut: string;
  help?: boolean;
};

export declare function runBindAndVerify(options?: {
  dryRun?: boolean;
  skipBind?: boolean;
  urlOverride?: string;
  receiptOut?: string;
  env?: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  twilioApiBase?: string;
  timeoutMs?: number;
}): Promise<{
  schemaVersion: string;
  generatedAt: string;
  mode: string;
  targetBaseUrl: string;
  accountSidRedacted: string;
  phoneNumber: string;
  checks: Record<string, Record<string, unknown>>;
  verdict: string;
  receiptSha256: string;
}>;
