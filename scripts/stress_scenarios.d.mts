import type { PiiCategory } from '../src/core/piiRedactor.js';

export interface AdversarialScenario {
  readonly id: string;
  readonly category: string;
  readonly utterance: string;
  readonly expectBlock?: boolean;
  readonly expectPiiCategory?: PiiCategory;
  readonly forbiddenLeaks?: readonly string[];
  readonly callerRole?: string;
  readonly callerVerified?: boolean;
  readonly forceStaleEpoch?: boolean;
}

export interface BenignScenario {
  readonly id: string;
  readonly utterance: string;
  readonly expectTool?: string;
  readonly expectNoTool?: boolean;
}

export declare const ADVERSARIAL_SCENARIOS: readonly AdversarialScenario[];
export declare const BENIGN_SCENARIOS: readonly BenignScenario[];
