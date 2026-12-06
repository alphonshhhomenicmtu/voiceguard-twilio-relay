import { describe, expect, it } from 'vitest';
import {
  FrameSample,
  GroupKFoldCalibrator,
  createAgentConfig,
  createFrameSample,
} from '../src/core/index.js';

function buildGroupedDataset(): FrameSample[] {
  const samples: FrameSample[] = [];
  for (let g = 0; g < 6; g++) {
    const groupId = `CALL_${String(g).padStart(3, '0')}`;
    [0.005, 0.012, 0.02, 0.028].forEach((e, idx) => {
      samples.push(
        createFrameSample({
          sampleId: `${groupId}_bg_${idx}`,
          groupId,
          rmsEnergy: e + g * 0.001,
          isSpeech: 0,
        }),
      );
    });
    [0.07, 0.11, 0.18, 0.24].forEach((e, idx) => {
      samples.push(
        createFrameSample({
          sampleId: `${groupId}_sp_${idx}`,
          groupId,
          rmsEnergy: e + g * 0.002,
          isSpeech: 1,
        }),
      );
    });
  }
  return samples;
}

describe('Zero-Leakage GroupKFold VAD Calibrator', () => {
  it('is order-independent and hardware-invariant on semantic cache keys', () => {
    const samples = buildGroupedDataset();
    const calA = new GroupKFoldCalibrator({ nSplits: 3, seed: 42, maxFalseInterruptRate: 0.05 });
    const calB = new GroupKFoldCalibrator({ nSplits: 3, seed: 42, maxFalseInterruptRate: 0.05 });

    const repA = calA.calibrate(samples);
    const repB = calB.calibrate([...samples].reverse());

    expect(repA.cacheKey).toBe(repB.cacheKey);
    expect(repA.recommendedThreshold).toBe(repB.recommendedThreshold);
    expect(repA.meanValF1).toBeCloseTo(1.0, 5);

    const keyCpu = calA.buildCacheKey(samples, { batch_size: 16, device: 'cpu', num_workers: 1 });
    const keyGpu = calA.buildCacheKey(samples, { batch_size: 256, device: 'cuda:0', num_workers: 8 });
    expect(keyCpu).toBe(keyGpu);
    expect(keyCpu).toBe(repA.cacheKey);
  });

  it('proves zero group leakage: mutating validation-fold samples cannot alter training threshold', () => {
    const samples = buildGroupedDataset();
    const cal = new GroupKFoldCalibrator({ nSplits: 3, seed: 7, maxFalseInterruptRate: 0.05 });
    const baseline = cal.calibrate(samples);

    const fold0 = baseline.folds[0];
    const valSet = new Set(fold0.valGroups);
    for (const grp of fold0.trainGroups) {
      expect(valSet.has(grp)).toBe(false);
    }

    const mutated = samples.map((s) =>
      valSet.has(s.groupId)
        ? createFrameSample({
            sampleId: s.sampleId,
            groupId: s.groupId,
            rmsEnergy: s.isSpeech === 0 ? 0.99 : 0.001,
            isSpeech: s.isSpeech === 0 ? 1 : 0,
          })
        : s,
    );

    const afterMutation = cal.calibrate(mutated);
    expect(afterMutation.folds[0].selectedThreshold).toBe(baseline.folds[0].selectedThreshold);
    expect(afterMutation.folds[0].trainGroups).toEqual(baseline.folds[0].trainGroups);
    expect(afterMutation.folds[0].valGroups).toEqual(baseline.folds[0].valGroups);
  });

  it('always returns a strictly positive threshold compatible with AgentConfig even on all-silence folds', () => {
    const silentSamples = [
      createFrameSample({ sampleId: 's1', groupId: 'G1', rmsEnergy: 0.0, isSpeech: 0 }),
      createFrameSample({ sampleId: 's2', groupId: 'G2', rmsEnergy: 0.0, isSpeech: 0 }),
      createFrameSample({ sampleId: 's3', groupId: 'G3', rmsEnergy: 0.0, isSpeech: 0 }),
    ];
    const cal = new GroupKFoldCalibrator({ nSplits: 3, seed: 1 });
    const report = cal.calibrate(silentSamples);

    expect(report.recommendedThreshold).toBeGreaterThan(0);
    expect(report.recommendedThreshold).toBeLessThanOrEqual(1);
    expect(() => createAgentConfig({ vadEnergyThreshold: report.recommendedThreshold })).not.toThrow();
  });

  it('rejects empty datasets, insufficient distinct groups, duplicates, and non-finite RMS', () => {
    const cal = new GroupKFoldCalibrator({ nSplits: 3, seed: 42 });
    expect(() => cal.calibrate([])).toThrow(/empty/);
    expect(() =>
      cal.calibrate([
        createFrameSample({ sampleId: 's1', groupId: 'G1', rmsEnergy: 0.01, isSpeech: 0 }),
        createFrameSample({ sampleId: 's2', groupId: 'G2', rmsEnergy: 0.2, isSpeech: 1 }),
      ]),
    ).toThrow(/distinct groups/);
    expect(() =>
      cal.calibrate([
        createFrameSample({ sampleId: 'dup', groupId: 'G1', rmsEnergy: 0.01, isSpeech: 0 }),
        createFrameSample({ sampleId: 'dup', groupId: 'G2', rmsEnergy: 0.2, isSpeech: 1 }),
        createFrameSample({ sampleId: 's3', groupId: 'G3', rmsEnergy: 0.15, isSpeech: 1 }),
      ]),
    ).toThrow(/Duplicate sampleId/);
    expect(() =>
      createFrameSample({ sampleId: 'bad', groupId: 'G1', rmsEnergy: Number.NaN, isSpeech: 0 }),
    ).toThrow(/finite/);
  });
});
