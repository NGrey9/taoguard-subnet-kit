import test from 'node:test';
import assert from 'node:assert/strict';
import { simulateYumaEpoch, detectWeightCopying, cosineSimilarity } from '../src/yuma.mjs';
import { YUMA_PRESETS } from '../src/presets.mjs';

test('Yuma Consensus satisfies clipping upper-bound and exact dTAO emission conservation invariants', () => {
  const preset = YUMA_PRESETS.healthy;
  const ep = preset.epochs[0];
  const sim = simulateYumaEpoch({
    validators: ep.validators,
    miners: ep.miners,
    weights: ep.weights,
    params: { kappa: 0.5, bondsMovingAvg: 0.9, emissionTao: 100, ownerCut: 0.18 },
  });

  assert.equal(sim.invariants.conservationPassed, true);
  assert.ok(sim.invariants.conservationDeltaTao <= 0.001);
  assert.equal(sim.invariants.ownerEmissionTao, 18);
  assert.ok(Math.abs(sim.invariants.totalIncentives - 1.0) <= 0.0001);
  assert.ok(Math.abs(sim.invariants.totalDividends - 1.0) <= 0.0001);

  // Every clipped weight W_clip[i][j] must be <= consensus[j] and <= W[i][j]
  for (let i = 0; i < ep.validators.length; i++) {
    for (let j = 0; j < ep.miners.length; j++) {
      assert.ok(sim.matrices.clippedWeights[i][j] <= sim.miners[j].consensus + 1e-6);
      assert.ok(sim.matrices.clippedWeights[i][j] <= sim.matrices.normalizedWeights[i][j] + 1e-6);
    }
  }
});

test('Yuma Consensus heavily clips rogue minority validator and penalizes dividend yield with bondsPenalty', () => {
  const validators = [
    { uid: 0, name: 'honest-1', stake: 40000 },
    { uid: 1, name: 'honest-2', stake: 40000 },
    { uid: 2, name: 'rogue', stake: 20000 },
  ];
  const miners = [
    { uid: 10, name: 'good-miner' },
    { uid: 11, name: 'bad-miner' },
  ];
  const weights = [
    [0.95, 0.05],
    [0.95, 0.05],
    [0.0, 1.0],
  ];

  const simNoPenalty = simulateYumaEpoch({ validators, miners, weights, params: { bondsPenalty: 0.0 } });
  const simPenalized = simulateYumaEpoch({ validators, miners, weights, params: { bondsPenalty: 0.8 } });

  // Honest consensus on bad-miner is 0.05; rogue validator putting 1.0 gets 95% clipped!
  assert.ok(simNoPenalty.validators[2].validatorTrust <= 0.06);
  assert.ok(simNoPenalty.validators[2].clippedFraction >= 0.94);
  assert.ok(simPenalized.validators[2].dividend < simNoPenalty.validators[2].dividend);
  assert.equal(simPenalized.invariants.conservationPassed, true);
});

test('Yuma Consensus handles Liquid Alpha EMA modulation and abstaining zero-weight validator safely', () => {
  const validators = [
    { uid: 0, name: 'v0', stake: 50000 },
    { uid: 1, name: 'v1', stake: 30000 },
    { uid: 2, name: 'v2-abstain', stake: 20000 },
  ];
  const miners = [
    { uid: 10, name: 'm0' },
    { uid: 11, name: 'm1' },
  ];
  const sim1 = simulateYumaEpoch({
    validators,
    miners,
    weights: [
      [0.7, 0.3],
      [0.6, 0.4],
      [0.0, 0.0],
    ],
    params: { liquidAlpha: true, alphaLow: 0.7, alphaHigh: 0.9 },
  });
  const sim2 = simulateYumaEpoch({
    validators,
    miners,
    weights: [
      [0.4, 0.6],
      [0.5, 0.5],
      [0.0, 0.0],
    ],
    prevBonds: sim1.matrices.bonds,
    params: { liquidAlpha: true, alphaLow: 0.7, alphaHigh: 0.9 },
  });

  assert.equal(sim1.validators[2].dividend, 0);
  assert.equal(sim2.invariants.conservationPassed, true);
  assert.ok(sim2.validators[0].dividend > 0);
});

test('Healthy Balanced Subnet preset produces HEALTHY verdict with 0 anomalies', () => {
  const p = YUMA_PRESETS.healthy;
  const analysis = detectWeightCopying(p.epochs, { yumaParams: p.params });
  assert.equal(analysis.verdict, 'HEALTHY');
  assert.equal(analysis.anomalyCount, 0);
  assert.equal(analysis.integrityScore, 100);
});

test('Weight-Copying Cartel preset detects lag-1 weight copiers, cartel clones, and dust stake spam', () => {
  const p = YUMA_PRESETS.weight_copying_cartel;
  const analysis = detectWeightCopying(p.epochs, { yumaParams: p.params });
  assert.equal(analysis.verdict, 'CRITICAL');
  const types = new Set(analysis.anomalies.map((a) => a.type));
  assert.ok(types.has('WEIGHT_COPYING_LAG'), 'Expected WEIGHT_COPYING_LAG anomaly');
  assert.ok(types.has('CARTEL_CLONE_WEIGHTS'), 'Expected CARTEL_CLONE_WEIGHTS anomaly');
  assert.ok(types.has('DUST_STAKE_SPAM'), 'Expected DUST_STAKE_SPAM anomaly');
});

test('Single-Whale Collusion preset detects WHALE_COLLUSION_DOMINANCE', () => {
  const p = YUMA_PRESETS.single_whale_collusion;
  const analysis = detectWeightCopying(p.epochs, { yumaParams: p.params });
  assert.equal(analysis.verdict, 'CRITICAL');
  assert.ok(analysis.anomalies.some((a) => a.type === 'WHALE_COLLUSION_DOMINANCE'));
});

test('Bond-Oscillation Attack preset detects BOND_OSCILLATION across alternating epochs', () => {
  const p = YUMA_PRESETS.bond_oscillation_attack;
  const analysis = detectWeightCopying(p.epochs, { yumaParams: p.params });
  assert.equal(analysis.verdict, 'CRITICAL');
  assert.ok(analysis.anomalies.some((a) => a.type === 'BOND_OSCILLATION'));
  assert.ok(Math.abs(cosineSimilarity([1, 0], [1, 0]) - 1) < 1e-9);
});
