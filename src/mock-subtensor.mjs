/**
 * Zero-Cost Loopback Mock Subtensor + Axon Integration Harness.
 *
 * Binds strictly to 127.0.0.1:0 (ephemeral OS-assigned loopback port) with
 * ephemeral crypto.randomBytes(32) synthetic keys — zero live TAO, zero testnet
 * flakiness, 100% deterministic CI testing for Bittensor subnet engineers.
 */

import http from 'node:http';
import crypto from 'node:crypto';
import { blake2b, bytesToHex, encodeSs58, validateSs58, calculateCommitReveal } from './crypto-ss58.mjs';
import { simulateYumaEpoch, detectWeightCopying } from './yuma.mjs';
import { auditAxonEndpoint } from './synapse-audit.mjs';

export function generateEphemeralKeypair(prefix = 42) {
  const pubkey = crypto.randomBytes(32);
  const signingSecret = crypto.randomBytes(32);
  return {
    ss58: encodeSs58(pubkey, prefix),
    publicKeyHex: '0x' + pubkey.toString('hex'),
    signingSecretHex: signingSecret.toString('hex'),
    sign(nonce, body) {
      return crypto
        .createHmac('sha256', signingSecret)
        .update(`${nonce}:${body}`)
        .digest('hex');
    },
  };
}

/**
 * Deterministic in-memory + loopback HTTP Mock Subtensor node.
 */
export class MockSubtensor {
  constructor(options = {}) {
    this.netuid = options.netuid ?? 1;
    this.tempo = options.tempo ?? 360;
    this.revealPeriodEpochs = options.revealPeriodEpochs ?? 1;
    this.block = options.startBlock ?? 4_500_000;
    this.minValidatorStake = options.minValidatorStake ?? 1000;
    this.neurons = [];
    this.commits = new Map(); // validatorUid -> { commitHash, commitEpoch, revealUnlockBlock }
    this.revealedWeights = new Map(); // validatorUid -> Map(minerUid -> weight)
    this.prevBonds = null;
    this.epochHistory = [];
    this.server = null;
    this.url = null;
  }

  getCurrentEpoch() {
    return Math.floor((this.block + this.netuid + 1) / (this.tempo + 1));
  }

  registerNeuron({ name, role = 'miner', stake = 0, axonEndpoint = null, keypair = null } = {}) {
    const uid = this.neurons.length;
    const kp = keypair ?? generateEphemeralKeypair(42);
    const coldkey = generateEphemeralKeypair(42).ss58;
    const neuron = {
      uid,
      name: name ?? `${role}-${uid}`,
      role,
      hotkey: kp.ss58,
      coldkey,
      signingSecretHex: kp.signingSecretHex,
      stake: Number(stake) || 0,
      validatorPermit: role === 'validator' && Number(stake) >= this.minValidatorStake,
      axonEndpoint,
      incentive: 0,
      dividends: 0,
      trust: 0,
      consensus: 0,
    };
    this.neurons.push(neuron);
    return { neuron, keypair: kp };
  }

  advanceBlocks(blocks = 1) {
    if (!Number.isInteger(blocks) || blocks < 0) {
      throw new RangeError('blocks must be a non-negative integer');
    }
    this.block += blocks;
    return { block: this.block, epoch: this.getCurrentEpoch() };
  }

  advanceEpochs(epochs = 1) {
    return this.advanceBlocks(epochs * (this.tempo + 1));
  }

  commitWeights({ validatorUid, uids, values, salt, versionKey = 1 }) {
    const validator = this.neurons.find((n) => n.uid === validatorUid && n.role === 'validator');
    if (!validator) {
      throw new Error(`Unknown validator UID ${validatorUid}`);
    }
    if (!validator.validatorPermit) {
      throw new Error(`Validator UID ${validatorUid} lacks validator permit (stake ${validator.stake} < ${this.minValidatorStake})`);
    }
    const plan = calculateCommitReveal({
      netuid: this.netuid,
      currentBlock: this.block,
      tempo: this.tempo,
      revealPeriodEpochs: this.revealPeriodEpochs,
      hotkey: validator.hotkey,
      uids,
      weights: values,
      salt,
      versionKey,
    });
    const record = {
      validatorUid,
      commitHash: plan.commitHash,
      commitBlock: this.block,
      commitEpoch: plan.currentEpoch,
      revealTargetEpoch: plan.revealTargetEpoch,
      revealUnlockBlock: plan.revealUnlockBlock,
    };
    this.commits.set(validatorUid, record);
    return record;
  }

  revealWeights({ validatorUid, uids, values, salt, versionKey = 1 }) {
    const validator = this.neurons.find((n) => n.uid === validatorUid && n.role === 'validator');
    if (!validator) {
      throw new Error(`Unknown validator UID ${validatorUid}`);
    }
    const pending = this.commits.get(validatorUid);
    if (!pending) {
      throw new Error(`No pending weight commit found for validator UID ${validatorUid}`);
    }
    const currentEpoch = this.getCurrentEpoch();
    if (currentEpoch < pending.revealTargetEpoch) {
      throw new Error(
        `Premature reveal: current epoch ${currentEpoch} < unlock epoch ${pending.revealTargetEpoch}`
      );
    }
    const recomputed = calculateCommitReveal({
      netuid: this.netuid,
      currentBlock: this.block,
      tempo: this.tempo,
      revealPeriodEpochs: this.revealPeriodEpochs,
      hotkey: validator.hotkey,
      uids,
      weights: values,
      salt,
      versionKey,
    });
    if (recomputed.commitHash !== pending.commitHash) {
      throw new Error(
        `Commit-Reveal hash mismatch for validator UID ${validatorUid}: expected ${pending.commitHash}, computed ${recomputed.commitHash}`
      );
    }

    const weightMap = new Map();
    for (let i = 0; i < uids.length; i++) {
      weightMap.set(uids[i], recomputed.quantizedWeightsU16[i]);
    }
    this.revealedWeights.set(validatorUid, weightMap);
    this.commits.delete(validatorUid);
    return {
      accepted: true,
      validatorUid,
      revealEpoch: currentEpoch,
      commitHash: pending.commitHash,
    };
  }

  runEpoch(yumaParams = {}) {
    const validators = this.neurons.filter((n) => n.role === 'validator' && n.validatorPermit);
    const miners = this.neurons.filter((n) => n.role === 'miner');
    if (validators.length === 0 || miners.length === 0) {
      throw new Error('Cannot run epoch without at least one permitted validator and one miner');
    }

    const weightsMatrix = validators.map((v) => {
      const wm = this.revealedWeights.get(v.uid);
      return miners.map((m) => (wm?.get(m.uid) ?? 0));
    });

    const sim = simulateYumaEpoch({
      validators,
      miners,
      weights: weightsMatrix,
      prevBonds: this.prevBonds,
      params: yumaParams,
    });
    this.prevBonds = sim.matrices.bonds;

    for (const mRes of sim.miners) {
      const target = this.neurons.find((n) => n.uid === mRes.uid);
      if (target) {
        target.incentive = mRes.incentive;
        target.consensus = mRes.consensus;
        target.trust = mRes.serverTrust;
      }
    }
    for (const vRes of sim.validators) {
      const target = this.neurons.find((n) => n.uid === vRes.uid);
      if (target) {
        target.dividends = vRes.dividend;
        target.trust = vRes.validatorTrust;
      }
    }

    const snapshot = {
      epoch: this.getCurrentEpoch(),
      block: this.block,
      validators: validators.map((v) => ({ uid: v.uid, name: v.name, hotkey: v.hotkey, stake: v.stake })),
      miners: miners.map((m) => ({ uid: m.uid, name: m.name, hotkey: m.hotkey })),
      weights: weightsMatrix,
      simulation: sim,
    };
    this.epochHistory.push(snapshot);
    return snapshot;
  }

  getMetagraph() {
    return {
      netuid: this.netuid,
      block: this.block,
      epoch: this.getCurrentEpoch(),
      tempo: this.tempo,
      neurons: this.neurons.map(({ signingSecretHex, ...pub }) => pub),
    };
  }

  async start() {
    if (this.server) return this.url;
    this.server = http.createServer((req, res) => {
      res.setHeader('connection', 'close');
      if (req.method === 'GET' && req.url === '/metagraph') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(this.getMetagraph()));
        return;
      }
      if (req.method === 'POST' && req.url === '/rpc') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          try {
            const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            let result;
            switch (rpc.method) {
              case 'subtensor_metagraph':
                result = this.getMetagraph();
                break;
              case 'subtensor_advanceBlocks':
                result = this.advanceBlocks(rpc.params?.blocks ?? 1);
                break;
              case 'subtensor_commitWeights':
                result = this.commitWeights(rpc.params ?? {});
                break;
              case 'subtensor_revealWeights':
                result = this.revealWeights(rpc.params ?? {});
                break;
              case 'subtensor_runEpoch':
                result = this.runEpoch(rpc.params ?? {});
                break;
              default:
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? null, error: { code: -32601, message: 'Method not found' } }));
                return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? null, result }));
          } catch (err) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: err.message } }));
          }
        });
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
    });

    await new Promise((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    const addr = this.server.address();
    this.url = `http://127.0.0.1:${addr.port}`;
    return this.url;
  }

  async stop() {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    this.url = null;
    if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
    await new Promise((resolve) => srv.close(resolve));
  }
}

/**
 * Loopback Mock Bittensor Miner Axon supporting hardened vs vulnerable modes,
 * latency/timeout simulation, monotonic nonce tracking, and payload size caps.
 */
export class MockAxon {
  constructor(options = {}) {
    this.name = options.name ?? 'mock-axon';
    this.mode = options.mode ?? 'hardened'; // 'hardened' | 'vulnerable'
    this.maxPayloadBytes = options.maxPayloadBytes ?? 65_536;
    this.latencyMs = options.latencyMs ?? 0;
    this.allowedHotkeys = new Map(); // ss58 -> { signingSecretHex, stake }
    this.lastNonceByHotkey = new Map();
    this.requestCount = 0;
    this.server = null;
    this.url = null;
  }

  allowValidator(hotkey, signingSecretHex, stake = 5000) {
    this.allowedHotkeys.set(hotkey, { signingSecretHex, stake });
  }

  async start() {
    if (this.server) return this.url;
    this.server = http.createServer((req, res) => {
      res.setHeader('connection', 'close');
      this.requestCount++;

      let totalBytes = 0;
      let abortedOversized = false;
      const chunks = [];

      req.on('data', (chunk) => {
        totalBytes += chunk.length;
        if (this.mode === 'hardened' && totalBytes > this.maxPayloadBytes) {
          abortedOversized = true;
          res.writeHead(413, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'Synapse payload exceeds maxPayloadBytes limit' }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', () => {
        if (abortedOversized) return;
        const rawBody = Buffer.concat(chunks).toString('utf8');

        const respond = () => {
          if (this.mode === 'hardened') {
            const hotkey = String(req.headers['bt_header_dendrite_hotkey'] ?? '');
            const nonceStr = String(req.headers['bt_header_dendrite_nonce'] ?? '');
            const sig = String(req.headers['bt_header_dendrite_signature'] ?? '');

            if (!hotkey || !nonceStr || !sig) {
              res.writeHead(401, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'Missing required bt_header_dendrite authentication headers' }));
              return;
            }
            const ss58Check = validateSs58(hotkey, { expectedPrefix: 42 });
            if (!ss58Check.valid) {
              res.writeHead(403, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'Invalid SS58 dendrite hotkey checksum' }));
              return;
            }
            const reg = this.allowedHotkeys.get(hotkey);
            if (!reg) {
              res.writeHead(403, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'Blacklisted unregistered dendrite hotkey' }));
              return;
            }
            const expectedSig = crypto
              .createHmac('sha256', Buffer.from(reg.signingSecretHex, 'hex'))
              .update(`${nonceStr}:${rawBody}`)
              .digest('hex');
            const sigBuf = Buffer.from(sig);
            const expBuf = Buffer.from(expectedSig);
            if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
              res.writeHead(401, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'Invalid dendrite request signature' }));
              return;
            }
            const nonce = BigInt(nonceStr.match(/^\d+$/) ? nonceStr : '0');
            const prevNonce = this.lastNonceByHotkey.get(hotkey) ?? 0n;
            if (nonce <= prevNonce) {
              res.writeHead(409, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'Replayed or non-monotonic bt_header_dendrite_nonce' }));
              return;
            }
            this.lastNonceByHotkey.set(hotkey, nonce);
          }

          let parsed;
          try {
            parsed = JSON.parse(rawBody);
          } catch (err) {
            if (this.mode === 'vulnerable') {
              res.writeHead(500, { 'content-type': 'text/plain' });
              res.end(`Traceback (most recent call last):\nSyntaxError: Unexpected JSON token (${err.message})`);
            } else {
              res.writeHead(400, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'Malformed Synapse JSON body' }));
            }
            return;
          }

          if (this.mode === 'hardened' && (typeof parsed?.prompt !== 'string' || parsed.prompt.length > 4096)) {
            res.writeHead(422, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'Synapse field "prompt" must be a string <= 4096 chars' }));
            return;
          }

          const digest = bytesToHex(blake2b(`${this.name}:${parsed?.prompt ?? ''}`, 16));
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              miner: this.name,
              completion: `verified:${digest}`,
              status: 'ok',
            })
          );
        };

        if (this.latencyMs > 0) {
          setTimeout(respond, this.latencyMs);
        } else {
          respond();
        }
      });
    });

    await new Promise((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    const addr = this.server.address();
    this.url = `http://127.0.0.1:${addr.port}/InferenceSynapse`;
    return this.url;
  }

  async stop() {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    this.url = null;
    if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
    await new Promise((resolve) => srv.close(resolve));
  }
}

/**
 * Run a complete deterministic zero-cost loopback Bittensor subnet integration suite:
 * - Spins up MockSubtensor + 3 MockAxons (2 hardened + 1 slow-timeout + 1 vulnerable wire probe target)
 * - Registers validators & miners with ephemeral random keys
 * - Verifies timeout enforcement on slow miner
 * - Runs Commit-Reveal weight cycle across 2 epochs & checks Yuma conservation + zero anomalies
 * - Audits hardened vs vulnerable Axons on loopback wire
 */
export async function runLoopbackHarnessSuite() {
  const subtensor = new MockSubtensor({ netuid: 42, tempo: 10, revealPeriodEpochs: 1 });
  const minerFast = new MockAxon({ name: 'miner-fast', mode: 'hardened', latencyMs: 5 });
  const minerBalanced = new MockAxon({ name: 'miner-balanced', mode: 'hardened', latencyMs: 10 });
  const minerSlow = new MockAxon({ name: 'miner-slow-timeout', mode: 'hardened', latencyMs: 250 });
  const minerVuln = new MockAxon({ name: 'miner-vulnerable', mode: 'vulnerable', latencyMs: 0 });

  try {
    const subtensorUrl = await subtensor.start();
    const [fastUrl, balancedUrl, slowUrl, vulnUrl] = await Promise.all([
      minerFast.start(),
      minerBalanced.start(),
      minerSlow.start(),
      minerVuln.start(),
    ]);

    const valA = subtensor.registerNeuron({ name: 'val-alpha', role: 'validator', stake: 25000 });
    const valB = subtensor.registerNeuron({ name: 'val-beta', role: 'validator', stake: 22000 });
    const m0 = subtensor.registerNeuron({ name: 'miner-fast', role: 'miner', axonEndpoint: fastUrl });
    const m1 = subtensor.registerNeuron({ name: 'miner-balanced', role: 'miner', axonEndpoint: balancedUrl });
    const m2 = subtensor.registerNeuron({ name: 'miner-slow-timeout', role: 'miner', axonEndpoint: slowUrl });

    for (const ax of [minerFast, minerBalanced, minerSlow]) {
      ax.allowValidator(valA.neuron.hotkey, valA.keypair.signingSecretHex, valA.neuron.stake);
      ax.allowValidator(valB.neuron.hotkey, valB.keypair.signingSecretHex, valB.neuron.stake);
    }

    // Query fast miner (succeeds) and slow miner with 60ms timeout (aborts deterministically)
    const body = JSON.stringify({ prompt: 'benchmark-task-1', max_tokens: 32 });
    const nonce1 = String(Date.now() * 1000 + 1);
    const fastRes = await fetch(fastUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        bt_header_dendrite_hotkey: valA.neuron.hotkey,
        bt_header_dendrite_nonce: nonce1,
        bt_header_dendrite_signature: valA.keypair.sign(nonce1, body),
      },
      body,
      signal: AbortSignal.timeout(1000),
    });
    const fastOk = fastRes.status === 200;

    let slowTimedOut = false;
    try {
      const nonceSlow = String(Date.now() * 1000 + 2);
      await fetch(slowUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          bt_header_dendrite_hotkey: valA.neuron.hotkey,
          bt_header_dendrite_nonce: nonceSlow,
          bt_header_dendrite_signature: valA.keypair.sign(nonceSlow, body),
        },
        body,
        signal: AbortSignal.timeout(60),
      });
    } catch {
      slowTimedOut = true;
    }

    // Commit-Reveal Epoch 1
    const minerUids = [m0.neuron.uid, m1.neuron.uid, m2.neuron.uid];
    const saltA = [101, 202, 303];
    const saltB = [404, 505, 606];
    subtensor.commitWeights({ validatorUid: valA.neuron.uid, uids: minerUids, values: [0.55, 0.40, 0.05], salt: saltA });
    subtensor.commitWeights({ validatorUid: valB.neuron.uid, uids: minerUids, values: [0.52, 0.42, 0.06], salt: saltB });

    // Confirm premature reveal is blocked
    let prematureRevealBlocked = false;
    try {
      subtensor.revealWeights({ validatorUid: valA.neuron.uid, uids: minerUids, values: [0.55, 0.40, 0.05], salt: saltA });
    } catch {
      prematureRevealBlocked = true;
    }

    subtensor.advanceEpochs(1);
    subtensor.revealWeights({ validatorUid: valA.neuron.uid, uids: minerUids, values: [0.55, 0.40, 0.05], salt: saltA });
    subtensor.revealWeights({ validatorUid: valB.neuron.uid, uids: minerUids, values: [0.52, 0.42, 0.06], salt: saltB });
    const epoch1 = subtensor.runEpoch();

    // Wire-level security audit on hardened vs vulnerable loopback Axons
    const hardenedWireAudit = await auditAxonEndpoint(balancedUrl, {
      hotkey: valB.neuron.hotkey,
      signFn: (nonce, _hk, raw) => valB.keypair.sign(nonce, raw),
      oversizedBytes: 70_000,
    });
    const vulnerableWireAudit = await auditAxonEndpoint(vulnUrl, {
      hotkey: valB.neuron.hotkey,
      signFn: (nonce, _hk, raw) => valB.keypair.sign(nonce, raw),
      oversizedBytes: 70_000,
    });

    const anomalyCheck = detectWeightCopying(subtensor.epochHistory);

    const passed =
      fastOk &&
      slowTimedOut &&
      prematureRevealBlocked &&
      epoch1.simulation.invariants.conservationPassed &&
      hardenedWireAudit.verdict === 'PASS' &&
      vulnerableWireAudit.verdict === 'FAIL' &&
      vulnerableWireAudit.findingCount >= 4 &&
      anomalyCheck.verdict === 'HEALTHY';

    return {
      passed,
      subtensorUrl,
      checks: {
        fastMinerQueryOk: fastOk,
        slowMinerTimeoutTriggered: slowTimedOut,
        prematureRevealBlocked,
        yumaConservationPassed: epoch1.simulation.invariants.conservationPassed,
        hardenedAxonWireVerdict: hardenedWireAudit.verdict,
        vulnerableAxonWireVerdict: vulnerableWireAudit.verdict,
        vulnerableAxonFindings: vulnerableWireAudit.findingCount,
        weightIntegrityVerdict: anomalyCheck.verdict,
      },
      metagraph: subtensor.getMetagraph(),
      hardenedWireAudit,
      vulnerableWireAudit,
    };
  } finally {
    await Promise.all([
      subtensor.stop(),
      minerFast.stop(),
      minerBalanced.stop(),
      minerSlow.stop(),
      minerVuln.stop(),
    ]);
  }
}
