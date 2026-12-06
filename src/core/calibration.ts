import { assertFiniteNumber, assertSafeInteger, computeSemanticCacheKey, validateExactId } from './config.js';

export interface FrameSample {
  readonly sampleId: string;
  readonly groupId: string;
  readonly rmsEnergy: number;
  readonly isSpeech: 0 | 1;
}

export interface FoldResult {
  readonly foldIndex: number;
  readonly trainGroups: readonly string[];
  readonly valGroups: readonly string[];
  readonly selectedThreshold: number;
  readonly valF1: number;
  readonly valFalseInterruptRate: number;
}

export interface CalibrationReport {
  readonly cacheKey: string;
  readonly seed: number;
  readonly nSplits: number;
  readonly recommendedThreshold: number;
  readonly meanValF1: number;
  readonly folds: readonly FoldResult[];
}

export function createFrameSample(input: {
  sampleId: string;
  groupId: string;
  rmsEnergy: number;
  isSpeech: 0 | 1;
}): FrameSample {
  const sampleId = validateExactId(input.sampleId, 'sampleId');
  const groupId = validateExactId(input.groupId, 'groupId');
  const rmsEnergy = assertFiniteNumber(input.rmsEnergy, 'rmsEnergy');
  if (rmsEnergy < 0 || rmsEnergy > 1) {
    throw new RangeError(`rmsEnergy must be in [0, 1], got ${rmsEnergy}`);
  }
  if (input.isSpeech !== 0 && input.isSpeech !== 1) {
    throw new TypeError(`isSpeech must be 0 or 1, got ${String(input.isSpeech)}`);
  }
  return Object.freeze({ sampleId, groupId, rmsEnergy, isSpeech: input.isSpeech });
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function computeMetrics(samples: readonly FrameSample[], threshold: number): { f1: number; fir: number } {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;

  for (const sample of samples) {
    const pred = sample.rmsEnergy >= threshold ? 1 : 0;
    if (pred === 1 && sample.isSpeech === 1) tp += 1;
    else if (pred === 1 && sample.isSpeech === 0) fp += 1;
    else if (pred === 0 && sample.isSpeech === 1) fn += 1;
    else tn += 1;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fir = fp + tn > 0 ? fp / (fp + tn) : 0;
  return { f1, fir };
}

/**
 * Zero-leakage GroupKFold VAD threshold calibrator.
 * Fits thresholds strictly on disjoint training speaker/call groups and computes
 * hardware-invariant semantic cache keys.
 */
export class GroupKFoldCalibrator {
  readonly nSplits: number;
  readonly seed: number;
  readonly maxFalseInterruptRate: number;

  constructor(options: { nSplits?: number; seed?: number; maxFalseInterruptRate?: number } = {}) {
    const nSplits = assertSafeInteger(options.nSplits ?? 3, 'nSplits');
    if (nSplits < 2) {
      throw new RangeError('nSplits must be an integer >= 2');
    }
    const seed = assertSafeInteger(options.seed ?? 42, 'seed');
    const maxFir = assertFiniteNumber(options.maxFalseInterruptRate ?? 0.05, 'maxFalseInterruptRate');
    if (maxFir < 0 || maxFir > 1) {
      throw new RangeError('maxFalseInterruptRate must be in [0, 1]');
    }
    this.nSplits = nSplits;
    this.seed = seed;
    this.maxFalseInterruptRate = maxFir;
  }

  buildCacheKey(
    samples: readonly FrameSample[],
    runtimeKnobs: { batch_size?: number; device?: string; num_workers?: number } = {},
  ): string {
    const ordered = [...samples]
      .map((s) => [s.sampleId, s.groupId, Number(s.rmsEnergy.toFixed(8)), s.isSpeech] as const)
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

    return computeSemanticCacheKey('vad_group_kfold_calibration', {
      seed: this.seed,
      n_splits: this.nSplits,
      max_false_interrupt_rate: this.maxFalseInterruptRate,
      samples: ordered,
      batch_size: runtimeKnobs.batch_size,
      device: runtimeKnobs.device,
      num_workers: runtimeKnobs.num_workers,
    });
  }

  calibrate(samples: readonly FrameSample[]): CalibrationReport {
    if (samples.length === 0) {
      throw new RangeError('samples must not be empty');
    }

    const seenIds = new Set<string>();
    const groupsMap = new Map<string, FrameSample[]>();

    for (const raw of samples) {
      const sample = createFrameSample(raw);
      if (seenIds.has(sample.sampleId)) {
        throw new RangeError(`Duplicate sampleId detected: '${sample.sampleId}'`);
      }
      seenIds.add(sample.sampleId);
      const list = groupsMap.get(sample.groupId);
      if (list) list.push(sample);
      else groupsMap.set(sample.groupId, [sample]);
    }

    const uniqueGroups = Array.from(groupsMap.keys()).sort();
    if (uniqueGroups.length < this.nSplits) {
      throw new RangeError(
        `Need at least nSplits=${this.nSplits} distinct groups, got ${uniqueGroups.length}`,
      );
    }

    const rng = mulberry32(this.seed);
    const shuffled = [...uniqueGroups];
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = shuffled[i];
      shuffled[i] = shuffled[j];
      shuffled[j] = tmp;
    }

    const foldGroups: string[][] = Array.from({ length: this.nSplits }, () => []);
    shuffled.forEach((grp, idx) => {
      foldGroups[idx % this.nSplits].push(grp);
    });

    const folds: FoldResult[] = [];
    for (let foldIdx = 0; foldIdx < this.nSplits; foldIdx++) {
      const valGroupSet = new Set(foldGroups[foldIdx]);
      const trainGroupSet = new Set(uniqueGroups.filter((g) => !valGroupSet.has(g)));

      for (const g of valGroupSet) {
        if (trainGroupSet.has(g)) {
          throw new Error('Group leakage detected between train and validation folds');
        }
      }

      const trainGroupsSorted = Array.from(trainGroupSet).sort();
      const valGroupsSorted = Array.from(valGroupSet).sort();
      const trainSamples = trainGroupsSorted.flatMap((g) => groupsMap.get(g) ?? []);
      const valSamples = valGroupsSorted.flatMap((g) => groupsMap.get(g) ?? []);

      const trainIds = new Set(trainSamples.map((s) => s.sampleId));
      for (const s of valSamples) {
        if (trainIds.has(s.sampleId)) {
          throw new Error('Sample ID leakage detected between train and validation folds');
        }
      }

      const selectedThreshold = this.fitThresholdTrainOnly(trainSamples);
      const valMetrics = computeMetrics(valSamples, selectedThreshold);

      folds.push(
        Object.freeze({
          foldIndex: foldIdx,
          trainGroups: Object.freeze(trainGroupsSorted),
          valGroups: Object.freeze(valGroupsSorted),
          selectedThreshold: Number(selectedThreshold.toFixed(6)),
          valF1: Number(valMetrics.f1.toFixed(6)),
          valFalseInterruptRate: Number(valMetrics.fir.toFixed(6)),
        }),
      );
    }

    const rawRecommended = folds.reduce((acc, f) => acc + f.selectedThreshold, 0) / folds.length;
    const recommendedThreshold = Number(Math.max(0.0001, Math.min(1, rawRecommended)).toFixed(6));
    const meanValF1 = Number(
      (folds.reduce((acc, f) => acc + f.valF1, 0) / folds.length).toFixed(6),
    );

    return Object.freeze({
      cacheKey: this.buildCacheKey(samples),
      seed: this.seed,
      nSplits: this.nSplits,
      recommendedThreshold,
      meanValF1,
      folds: Object.freeze(folds),
    });
  }

  private fitThresholdTrainOnly(trainSamples: readonly FrameSample[]): number {
    const uniqueEnergies = Array.from(new Set(trainSamples.map((s) => s.rmsEnergy))).sort(
      (a, b) => a - b,
    );
    const candidateSet = new Set<number>(uniqueEnergies);
    for (let i = 0; i < uniqueEnergies.length - 1; i++) {
      candidateSet.add(0.5 * (uniqueEnergies[i] + uniqueEnergies[i + 1]));
    }
    // Always include an upper ceiling candidate so all-non-speech folds can achieve FIR = 0.0
    candidateSet.add(1.0);

    const candidates = Array.from(candidateSet).sort((a, b) => a - b);

    interface ScoredCandidate {
      readonly f1: number;
      readonly negFir: number;
      readonly threshold: number;
    }

    const feasible: ScoredCandidate[] = [];
    const all: ScoredCandidate[] = [];

    for (const threshold of candidates) {
      const { f1, fir } = computeMetrics(trainSamples, threshold);
      const entry: ScoredCandidate = {
        f1: Number(f1.toFixed(12)),
        negFir: Number((-fir).toFixed(12)),
        threshold,
      };
      all.push(entry);
      if (fir <= this.maxFalseInterruptRate) {
        feasible.push(entry);
      }
    }

    const pool = feasible.length > 0 ? feasible : all;
    let best = pool[0];
    for (const item of pool) {
      if (item.f1 > best.f1 || (item.f1 === best.f1 && item.negFir > best.negFir)) {
        best = item;
      }
    }

    const tied = pool.filter((item) => item.f1 === best.f1 && item.negFir === best.negFir);
    const minT = tied[0].threshold;
    const maxT = tied[tied.length - 1].threshold;
    return Math.max(0.0001, Math.min(1.0, 0.5 * (minT + maxT)));
  }
}
