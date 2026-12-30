/**
 * Deterministic Fixed-Precision / BigInt-Safe Bittensor Yuma Consensus Engine
 * & Commit-Reveal Weight-Copying / Collusion Anomaly Detector.
 *
 * Implements Bittensor Yuma Consensus clipping (W_clip), stake-weighted median
 * consensus (C_j), EMA bonds (with optional Liquid Alpha modulation), validator
 * trust, miner incentives, validator dividends, and dTAO 18/41/41 emission split.
 */

const SCALE = 1_000_000_000n; // 1e9 fixed-point precision (rao-aligned)
const SCALE_NUM = 1_000_000_000;

function toFixed(x) {
  if (!Number.isFinite(x) || x <= 0) return 0n;
  return BigInt(Math.round(x * SCALE_NUM));
}

function fromFixed(bi) {
  return Number(bi) / SCALE_NUM;
}

function mulFixed(a, b) {
  return (a * b) / SCALE;
}

function divFixed(a, b) {
  if (b === 0n) return 0n;
  return (a * SCALE) / b;
}

function round6(n) {
  return Math.round(n * 1_000_000) / 1_000_000;
}

/**
 * Compute stake-weighted kappa-quantile consensus C_j for a single miner column.
 * Matches Subtensor Yuma Consensus: sort validators by weight descending and find
 * the weight threshold at which cumulative active stake reaches `kappa`.
 */
function weightedKappaConsensus(stakesFixed, colWeightsFixed, kappaFixed) {
  const pairs = [];
  let totalStake = 0n;
  for (let i = 0; i < stakesFixed.length; i++) {
    if (stakesFixed[i] > 0n) {
      pairs.push({ s: stakesFixed[i], w: colWeightsFixed[i] });
      totalStake += stakesFixed[i];
    }
  }
  if (pairs.length === 0 || totalStake === 0n) return 0n;

  pairs.sort((a, b) => (b.w > a.w ? 1 : b.w < a.w ? -1 : 0));

  // Target stake threshold = kappa * totalStake
  const target = mulFixed(kappaFixed, totalStake);
  let cum = 0n;
  for (let k = 0; k < pairs.length; k++) {
    cum += pairs[k].s;
    if (cum >= target) {
      return pairs[k].w;
    }
  }
  return pairs[pairs.length - 1].w;
}

/**
 * Simulate one epoch of Bittensor Yuma Consensus deterministically using BigInt fixed-point math.
 *
 * @param {object} input
 * @param {Array<{uid:number, name?:string, hotkey?:string, stake:number}>} input.validators
 * @param {Array<{uid:number, name?:string, hotkey?:string}>} input.miners
 * @param {number[][]} input.weights - Matrix [validatorIdx][minerIdx]
 * @param {number[][]} [input.prevBonds] - Optional previous epoch bond matrix [validatorIdx][minerIdx]
 * @param {object} [input.params] - Consensus parameters
 */
export function simulateYumaEpoch(input) {
  if (!input || !Array.isArray(input.validators) || !Array.isArray(input.miners) || !Array.isArray(input.weights)) {
    throw new Error('simulateYumaEpoch requires validators, miners, and weights arrays');
  }
  const V = input.validators.length;
  const M = input.miners.length;
  if (V === 0 || M === 0) {
    throw new Error('validators and miners must be non-empty');
  }
  if (input.weights.length !== V) {
    throw new Error(`weights row count (${input.weights.length}) must match validators (${V})`);
  }

  const params = input.params ?? {};
  const kappa = Number.isFinite(params.kappa) ? Math.min(0.99, Math.max(0.01, params.kappa)) : 0.5;
  const bondsMovingAvg = Number.isFinite(params.bondsMovingAvg)
    ? Math.min(0.99, Math.max(0.0, params.bondsMovingAvg))
    : 0.9; // 0.9 retention -> 0.1 EMA update rate (Subtensor default 900_000 / 1_000_000)
  const bondsPenalty = Number.isFinite(params.bondsPenalty)
    ? Math.min(1.0, Math.max(0.0, params.bondsPenalty))
    : 0.0;
  const liquidAlpha = Boolean(params.liquidAlpha);
  const alphaLow = Number.isFinite(params.alphaLow) ? params.alphaLow : 0.7;
  const alphaHigh = Number.isFinite(params.alphaHigh) ? params.alphaHigh : 0.9;
  const emissionTao = Number.isFinite(params.emissionTao) && params.emissionTao > 0 ? params.emissionTao : 100.0;
  const ownerCut = Number.isFinite(params.ownerCut) ? Math.min(0.5, Math.max(0, params.ownerCut)) : 0.18;
  const remainingShare = 1 - ownerCut;
  const minerShare = Number.isFinite(params.minerShare) ? params.minerShare : remainingShare / 2;
  const validatorShare = Number.isFinite(params.validatorShare) ? params.validatorShare : remainingShare / 2;

  const kappaFixed = toFixed(kappa);
  const baseBetaFixed = toFixed(1 - bondsMovingAvg);
  const penaltyFixed = toFixed(bondsPenalty);

  // 1. Normalize validator stakes
  const rawStakes = input.validators.map((v) => toFixed(Math.max(0, Number(v.stake) || 0)));
  const totalRawStake = rawStakes.reduce((a, b) => a + b, 0n);
  if (totalRawStake === 0n) {
    throw new Error('Total validator stake must be greater than zero');
  }
  const S = rawStakes.map((s) => divFixed(s, totalRawStake));

  // 2. Row-normalize weight matrix W[i][j]
  const W = [];
  const activeMask = [];
  for (let i = 0; i < V; i++) {
    const row = input.weights[i];
    if (!Array.isArray(row) || row.length !== M) {
      throw new Error(`weights[${i}] length must match miners (${M})`);
    }
    const rawRow = row.map((val) => toFixed(Math.max(0, Number(val) || 0)));
    const rowSum = rawRow.reduce((a, b) => a + b, 0n);
    if (rowSum === 0n) {
      W.push(new Array(M).fill(0n));
      activeMask.push(false);
    } else {
      W.push(rawRow.map((x) => divFixed(x, rowSum)));
      activeMask.push(true);
    }
  }

  // Re-normalize active stakes for consensus calculation
  const activeStakeSum = S.reduce((acc, s, i) => (activeMask[i] ? acc + s : acc), 0n);
  const S_active = S.map((s, i) => (activeMask[i] && activeStakeSum > 0n ? divFixed(s, activeStakeSum) : 0n));

  // 3. Pre-rank P_j and stake-weighted median consensus C_j
  const preRank = new Array(M).fill(0n);
  const consensus = new Array(M).fill(0n);
  const serverTrust = new Array(M).fill(0n);

  for (let j = 0; j < M; j++) {
    const col = new Array(V);
    let pr = 0n;
    let st = 0n;
    for (let i = 0; i < V; i++) {
      col[i] = W[i][j];
      pr += mulFixed(S_active[i], W[i][j]);
      if (W[i][j] > 0n) st += S_active[i];
    }
    preRank[j] = pr;
    serverTrust[j] = st;
    consensus[j] = weightedKappaConsensus(S_active, col, kappaFixed);
  }

  // 4. Clip weights: W_clip[i][j] = min(W[i][j], C_j)
  const W_clip = Array.from({ length: V }, (_, i) =>
    Array.from({ length: M }, (_, j) => (W[i][j] < consensus[j] ? W[i][j] : consensus[j]))
  );

  // 5. Post-clipping Rank R_j and Miner Incentives I_j
  const rank = new Array(M).fill(0n);
  for (let j = 0; j < M; j++) {
    let r = 0n;
    for (let i = 0; i < V; i++) {
      r += mulFixed(S_active[i], W_clip[i][j]);
    }
    rank[j] = r;
  }
  const rankSum = rank.reduce((a, b) => a + b, 0n);
  const incentives = rank.map((r) => (rankSum > 0n ? divFixed(r, rankSum) : 0n));

  // 6. Validator Trust T_v[i] = sum_j(W_clip[i][j]) / sum_j(W[i][j]) and clip ratio
  const validatorTrust = new Array(V).fill(0n);
  const clippedFraction = new Array(V).fill(0n);
  for (let i = 0; i < V; i++) {
    const wSum = W[i].reduce((a, b) => a + b, 0n);
    const wcSum = W_clip[i].reduce((a, b) => a + b, 0n);
    if (wSum > 0n) {
      validatorTrust[i] = divFixed(wcSum, wSum);
      clippedFraction[i] = SCALE - validatorTrust[i];
    }
  }

  // 7. Instantaneous Bonds B_inst[i][j] with optional out-of-consensus penalty
  const B_inst = Array.from({ length: V }, () => new Array(M).fill(0n));
  for (let j = 0; j < M; j++) {
    const colRaw = new Array(V).fill(0n);
    let colSum = 0n;
    for (let i = 0; i < V; i++) {
      const excess = W[i][j] > W_clip[i][j] ? W[i][j] - W_clip[i][j] : 0n;
      const penalizedW = W_clip[i][j] > mulFixed(penaltyFixed, excess)
        ? W_clip[i][j] - mulFixed(penaltyFixed, excess)
        : 0n;
      colRaw[i] = mulFixed(S_active[i], penalizedW);
      colSum += colRaw[i];
    }
    for (let i = 0; i < V; i++) {
      B_inst[i][j] = colSum > 0n ? divFixed(colRaw[i], colSum) : 0n;
    }
  }

  // 8. EMA Bonds update B[i][j]
  const hasPrevBonds = Array.isArray(input.prevBonds) && input.prevBonds.length === V;
  const B = Array.from({ length: V }, () => new Array(M).fill(0n));
  for (let j = 0; j < M; j++) {
    // Liquid Alpha adjusts per-miner EMA speed according to consensus strength
    let betaFixed = baseBetaFixed;
    if (liquidAlpha) {
      const effectiveAlpha = alphaLow + (alphaHigh - alphaLow) * fromFixed(consensus[j]);
      betaFixed = toFixed(1 - Math.min(0.99, Math.max(0.01, effectiveAlpha)));
    }
    let colSum = 0n;
    for (let i = 0; i < V; i++) {
      if (hasPrevBonds) {
        const prev = toFixed(Math.max(0, Number(input.prevBonds[i]?.[j]) || 0));
        B[i][j] = mulFixed(SCALE - betaFixed, prev) + mulFixed(betaFixed, B_inst[i][j]);
      } else {
        B[i][j] = B_inst[i][j];
      }
      colSum += B[i][j];
    }
    if (colSum > 0n) {
      for (let i = 0; i < V; i++) {
        B[i][j] = divFixed(B[i][j], colSum);
      }
    }
  }

  // 9. Validator Dividends D_i = sum_j(B[i][j] * I_j), normalized
  const rawDividends = new Array(V).fill(0n);
  for (let i = 0; i < V; i++) {
    let d = 0n;
    for (let j = 0; j < M; j++) {
      d += mulFixed(B[i][j], incentives[j]);
    }
    rawDividends[i] = d;
  }
  const divSum = rawDividends.reduce((a, b) => a + b, 0n);
  const dividends = rawDividends.map((d) => (divSum > 0n ? divFixed(d, divSum) : 0n));

  // 10. Emission TAO distribution + conservation audit
  const ownerEmissionTao = round6(emissionTao * ownerCut);
  const minerPoolTao = emissionTao * minerShare;
  const validatorPoolTao = emissionTao * validatorShare;

  const minerResults = input.miners.map((m, j) => {
    const inc = fromFixed(incentives[j]);
    return {
      uid: m.uid ?? j,
      name: m.name ?? `miner-${m.uid ?? j}`,
      hotkey: m.hotkey ?? null,
      preRank: round6(fromFixed(preRank[j])),
      consensus: round6(fromFixed(consensus[j])),
      rank: round6(fromFixed(rank[j])),
      serverTrust: round6(fromFixed(serverTrust[j])),
      incentive: round6(inc),
      emissionTao: round6(minerPoolTao * inc),
    };
  });

  const validatorResults = input.validators.map((v, i) => {
    const div = fromFixed(dividends[i]);
    const stakeShare = fromFixed(S[i]);
    return {
      uid: v.uid ?? i,
      name: v.name ?? `validator-${v.uid ?? i}`,
      hotkey: v.hotkey ?? null,
      stakeTao: Number(v.stake) || 0,
      stakeShare: round6(stakeShare),
      validatorTrust: round6(fromFixed(validatorTrust[i])),
      clippedFraction: round6(fromFixed(clippedFraction[i])),
      dividend: round6(div),
      emissionTao: round6(validatorPoolTao * div),
      // Dividend-to-stake efficiency ratio (>1 outperforms average, <1 penalized by clipping/bonds)
      yieldEfficiency: stakeShare > 0 ? round6(div / stakeShare) : 0,
    };
  });

  const totalIncentives = round6(minerResults.reduce((a, m) => a + m.incentive, 0));
  const totalDividends = round6(validatorResults.reduce((a, v) => a + v.dividend, 0));
  const totalMinerTao = round6(minerResults.reduce((a, m) => a + m.emissionTao, 0));
  const totalValidatorTao = round6(validatorResults.reduce((a, v) => a + v.emissionTao, 0));
  const totalDistributedTao = round6(ownerEmissionTao + totalMinerTao + totalValidatorTao);
  const conservationDeltaTao = round6(Math.abs(totalDistributedTao - emissionTao));

  return {
    params: {
      kappa,
      bondsMovingAvg,
      bondsPenalty,
      liquidAlpha,
      alphaLow,
      alphaHigh,
      emissionTao,
      ownerCut,
      minerShare: round6(minerShare),
      validatorShare: round6(validatorShare),
    },
    miners: minerResults,
    validators: validatorResults,
    matrices: {
      normalizedWeights: W.map((row) => row.map((x) => round6(fromFixed(x)))),
      clippedWeights: W_clip.map((row) => row.map((x) => round6(fromFixed(x)))),
      bonds: B.map((row) => row.map((x) => round6(fromFixed(x)))),
    },
    invariants: {
      totalStakeTao: round6(Number(totalRawStake) / SCALE_NUM),
      totalIncentives,
      totalDividends,
      ownerEmissionTao,
      totalMinerTao,
      totalValidatorTao,
      totalDistributedTao,
      conservationDeltaTao,
      conservationPassed: conservationDeltaTao <= 0.001 && (rankSum === 0n || Math.abs(totalIncentives - 1) <= 0.001),
    },
  };
}

function normalizeRow(row) {
  const clean = row.map((x) => Math.max(0, Number(x) || 0));
  const sum = clean.reduce((a, b) => a + b, 0);
  if (sum <= 0) return clean.map(() => 0);
  return clean.map((x) => x / sum);
}

export function cosineSimilarity(a, b) {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

export function l1Distance(a, b) {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    sum += Math.abs(a[i] - b[i]);
  }
  return sum;
}

function herfindahlIndex(row) {
  return row.reduce((acc, w) => acc + w * w, 0);
}

/**
 * Multi-epoch Commit-Reveal Weight-Copying & Collusion Anomaly Detector.
 *
 * Detects:
 * 1. Lag-1 weight copying (validator A at epoch t closely tracks validator B at epoch t-1 while B moved)
 * 2. Same-epoch cartel weight cloning on concentrated/skewed vectors
 * 3. Single-miner / self-weight dominance & whale consensus capture
 * 4. Dust / low-stake Sybil outlier spam
 * 5. Sudden bond oscillation / epoch-to-epoch flip-flop attacks
 *
 * @param {Array<{epoch:number, validators:Array, miners:Array, weights:number[][]}>} epochs
 * @param {object} [options]
 */
export function detectWeightCopying(epochs, options = {}) {
  if (!Array.isArray(epochs) || epochs.length === 0) {
    throw new Error('detectWeightCopying requires a non-empty epochs array');
  }

  const lagCosineThreshold = options.lagCosineThreshold ?? 0.985;
  const cloneCosineThreshold = options.cloneCosineThreshold ?? 0.996;
  const selfWeightDominanceThreshold = options.selfWeightDominanceThreshold ?? 0.72;
  const whaleStakeThreshold = options.whaleStakeThreshold ?? 0.45;
  const dustStakeShareThreshold = options.dustStakeShareThreshold ?? 0.005;
  const oscillationL1Threshold = options.oscillationL1Threshold ?? 0.85;

  const anomalies = [];
  const epochSimulations = [];
  let prevBonds = null;

  for (let e = 0; e < epochs.length; e++) {
    const ep = epochs[e];
    const sim = simulateYumaEpoch({
      validators: ep.validators,
      miners: ep.miners,
      weights: ep.weights,
      prevBonds,
      params: options.yumaParams ?? ep.params,
    });
    prevBonds = sim.matrices.bonds;
    epochSimulations.push({
      epoch: ep.epoch ?? e + 1,
      simulation: sim,
    });
  }

  // Track lag-copying pairs across consecutive epochs
  const lagPairHits = new Map();
  const oscillationHits = new Map();

  for (let e = 1; e < epochs.length; e++) {
    const prev = epochs[e - 1];
    const curr = epochs[e];
    const prevW = prev.weights.map(normalizeRow);
    const currW = curr.weights.map(normalizeRow);
    const V = Math.min(prevW.length, currW.length);

    for (let i = 0; i < V; i++) {
      // Check epoch-to-epoch oscillation for validator i
      const l1Shift = l1Distance(prevW[i], currW[i]);
      if (l1Shift >= oscillationL1Threshold) {
        const list = oscillationHits.get(i) ?? [];
        list.push({ epoch: curr.epoch ?? e + 1, l1Shift: round6(l1Shift) });
        oscillationHits.set(i, list);
      }

      // Check lag-1 copying: currW[i] copies prevW[j] while leader j moved in curr
      for (let j = 0; j < V; j++) {
        if (i === j) continue;
        const leaderDrift = l1Distance(prevW[j], currW[j]);
        if (leaderDrift < 0.12) continue; // Leader didn't meaningfully change; avoid flagging honest static ground truth

        const lagCos = cosineSimilarity(currW[i], prevW[j]);
        const sameEpochCos = cosineSimilarity(currW[i], currW[j]);
        const lagL1 = l1Distance(currW[i], prevW[j]);

        // True lag-copier is much closer to leader's PREVIOUS epoch weights than leader's CURRENT weights
        if (lagCos >= lagCosineThreshold && lagCos > sameEpochCos + 0.015 && lagL1 <= 0.15) {
          const key = `${i}->${j}`;
          const hits = lagPairHits.get(key) ?? [];
          hits.push({
            epoch: curr.epoch ?? e + 1,
            lagCosine: round6(lagCos),
            sameEpochCosine: round6(sameEpochCos),
            lagL1: round6(lagL1),
            leaderDrift: round6(leaderDrift),
          });
          lagPairHits.set(key, hits);
        }
      }
    }
  }

  const latestEpoch = epochs[epochs.length - 1];
  const latestSim = epochSimulations[epochSimulations.length - 1].simulation;
  const latestW = latestEpoch.weights.map(normalizeRow);
  const V = latestEpoch.validators.length;

  // Emit lag-copying anomalies
  for (const [key, hits] of lagPairHits.entries()) {
    const [copierIdx, leaderIdx] = key.split('->').map(Number);
    const copier = latestEpoch.validators[copierIdx];
    const leader = latestEpoch.validators[leaderIdx];
    const avgLagCos = round6(hits.reduce((a, h) => a + h.lagCosine, 0) / hits.length);
    anomalies.push({
      id: 'YUMA-ANOM-001',
      type: 'WEIGHT_COPYING_LAG',
      severity: hits.length >= 2 || avgLagCos >= 0.995 ? 'CRITICAL' : 'HIGH',
      validatorUid: copier.uid ?? copierIdx,
      validatorName: copier.name ?? `validator-${copier.uid ?? copierIdx}`,
      targetUid: leader.uid ?? leaderIdx,
      targetName: leader.name ?? `validator-${leader.uid ?? leaderIdx}`,
      evidence: {
        epochsFlagged: hits.length,
        avgLagCosine: avgLagCos,
        samples: hits,
      },
      summary: `Validator ${copier.name ?? copier.uid} lags ${leader.name ?? leader.uid}'s prior-epoch weights (avg lag cosine ${avgLagCos} across ${hits.length} epoch(s)).`,
      remediation: 'Enable Commit-Reveal v3 with reveal_period >= 2 epochs and tune Liquid Alpha so delayed weight copies lose bond compounding.',
    });
  }

  // Emit same-epoch cartel cloning (skewed near-identical rows across validators)
  const clonedPairs = new Set();
  const minCloneHhi = Math.max(0.32, 1.5 / Math.max(1, latestEpoch.miners.length));
  for (let i = 0; i < V; i++) {
    for (let j = i + 1; j < V; j++) {
      const cos = cosineSimilarity(latestW[i], latestW[j]);
      const hhiI = herfindahlIndex(latestW[i]);
      const hhiJ = herfindahlIndex(latestW[j]);
      const l1 = l1Distance(latestW[i], latestW[j]);
      if (cos >= cloneCosineThreshold && l1 <= 0.03 && (hhiI >= minCloneHhi || hhiJ >= minCloneHhi)) {
        const pairKey = `${i}:${j}`;
        if (!clonedPairs.has(pairKey)) {
          clonedPairs.add(pairKey);
          const vA = latestEpoch.validators[i];
          const vB = latestEpoch.validators[j];
          anomalies.push({
            id: 'YUMA-ANOM-002',
            type: 'CARTEL_CLONE_WEIGHTS',
            severity: 'HIGH',
            validatorUid: vA.uid ?? i,
            validatorName: vA.name ?? `validator-${vA.uid ?? i}`,
            targetUid: vB.uid ?? j,
            targetName: vB.name ?? `validator-${vB.uid ?? j}`,
            evidence: {
              cosineSimilarity: round6(cos),
              l1Distance: round6(l1),
              hhiConcentration: round6(Math.max(hhiI, hhiJ)),
            },
            summary: `Validators ${vA.name ?? vA.uid} and ${vB.name ?? vB.uid} submitted near-identical concentrated weights (cosine ${round6(cos)}, HHI ${round6(Math.max(hhiI, hhiJ))}).`,
            remediation: 'Investigate shared validator backend/oracle or coordinated collusion; require independent miner verification challenges.',
          });
        }
      }
    }
  }

  // Emit self-weight / single-miner dominance & whale consensus capture
  for (let i = 0; i < V; i++) {
    const vMeta = latestSim.validators[i];
    const row = latestW[i];
    let maxWeight = 0;
    let maxMinerIdx = 0;
    for (let j = 0; j < row.length; j++) {
      if (row[j] > maxWeight) {
        maxWeight = row[j];
        maxMinerIdx = j;
      }
    }
    const targetMiner = latestEpoch.miners[maxMinerIdx];
    const isWhale = vMeta.stakeShare >= whaleStakeThreshold;
    const isDominant = maxWeight >= selfWeightDominanceThreshold && latestEpoch.miners.length >= 3;

    if (isDominant) {
      anomalies.push({
        id: 'YUMA-ANOM-003',
        type: isWhale ? 'WHALE_COLLUSION_DOMINANCE' : 'SELF_WEIGHT_DOMINANCE',
        severity: isWhale ? 'CRITICAL' : 'HIGH',
        validatorUid: vMeta.uid,
        validatorName: vMeta.name,
        targetUid: targetMiner.uid ?? maxMinerIdx,
        targetName: targetMiner.name ?? `miner-${targetMiner.uid ?? maxMinerIdx}`,
        evidence: {
          maxWeight: round6(maxWeight),
          stakeShare: vMeta.stakeShare,
          validatorTrust: vMeta.validatorTrust,
          clippedFraction: vMeta.clippedFraction,
        },
        summary: isWhale
          ? `Whale validator ${vMeta.name} (${(vMeta.stakeShare * 100).toFixed(1)}% stake) directs ${(maxWeight * 100).toFixed(1)}% weight to ${targetMiner.name ?? targetMiner.uid}, distorting Yuma consensus.`
          : `Validator ${vMeta.name} concentrates ${(maxWeight * 100).toFixed(1)}% weight on single miner ${targetMiner.name ?? targetMiner.uid} (trust ${vMeta.validatorTrust}).`,
        remediation: 'Enforce per-miner max weight caps, increase kappa or bonds_penalty, and audit hotkey/coldkey clustering between validator and favored miner.',
      });
    }

    // Dust / Sybil low-stake outlier spam
    if (vMeta.stakeShare < dustStakeShareThreshold && vMeta.clippedFraction >= 0.45) {
      anomalies.push({
        id: 'YUMA-ANOM-004',
        type: 'DUST_STAKE_SPAM',
        severity: 'MEDIUM',
        validatorUid: vMeta.uid,
        validatorName: vMeta.name,
        evidence: {
          stakeTao: vMeta.stakeTao,
          stakeShare: vMeta.stakeShare,
          clippedFraction: vMeta.clippedFraction,
        },
        summary: `Low-stake validator ${vMeta.name} (${vMeta.stakeTao} TAO, ${(vMeta.stakeShare * 100).toFixed(3)}% share) submitted heavily clipped outlier weights (${(vMeta.clippedFraction * 100).toFixed(1)}% clipped).`,
        remediation: 'Verify validator permit minimum stake threshold (min_validator_stake) and filter sub-permit UIDs in metagraph scoring.',
      });
    }
  }

  // Emit sudden bond oscillation attacks
  for (const [valIdx, hits] of oscillationHits.entries()) {
    const vMeta = latestSim.validators[valIdx];
    const avgShift = round6(hits.reduce((a, h) => a + h.l1Shift, 0) / hits.length);
    if (hits.length >= 2 || (hits.length >= 1 && vMeta.validatorTrust < 0.72)) {
      anomalies.push({
        id: 'YUMA-ANOM-005',
        type: 'BOND_OSCILLATION',
        severity: hits.length >= 2 ? 'CRITICAL' : 'HIGH',
        validatorUid: vMeta.uid,
        validatorName: vMeta.name,
        evidence: {
          oscillatingEpochs: hits.length,
          avgL1Shift: avgShift,
          latestValidatorTrust: vMeta.validatorTrust,
          samples: hits,
        },
        summary: `Validator ${vMeta.name} exhibits severe epoch-to-epoch weight flip-flopping (avg L1 shift ${avgShift} across ${hits.length} transition(s), trust ${vMeta.validatorTrust}).`,
        remediation: 'Increase bonds_moving_average smoothing or enable Liquid Alpha damping with bonds_penalty > 0 to neutralize oscillation attacks.',
      });
    }
  }

  // Compute subnet integrity score (100 = completely healthy, 0 = compromised)
  const severityPenalty = { CRITICAL: 32, HIGH: 18, MEDIUM: 8, LOW: 3 };
  const totalPenalty = anomalies.reduce((sum, a) => sum + (severityPenalty[a.severity] ?? 5), 0);
  const integrityScore = Math.max(0, Math.min(100, 100 - totalPenalty));

  const hasCritical = anomalies.some((a) => a.severity === 'CRITICAL');
  const hasHigh = anomalies.some((a) => a.severity === 'HIGH');
  const verdict = hasCritical ? 'CRITICAL' : hasHigh || anomalies.length > 0 ? 'WARN' : 'HEALTHY';

  return {
    verdict,
    integrityScore,
    epochsAnalyzed: epochs.length,
    anomalyCount: anomalies.length,
    anomalies,
    latestEpoch: epochSimulations[epochSimulations.length - 1],
    epochHistory: epochSimulations,
  };
}
