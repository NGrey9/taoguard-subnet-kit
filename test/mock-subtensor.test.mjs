import test from 'node:test';
import assert from 'node:assert/strict';
import { MockSubtensor, MockAxon, runLoopbackHarnessSuite } from '../src/mock-subtensor.mjs';
import { auditAxonEndpoint } from '../src/synapse-audit.mjs';

test('MockSubtensor enforces Commit-Reveal unlock epoch and tamper-proof Blake2b-256 hash', async () => {
  const st = new MockSubtensor({ netuid: 7, tempo: 20, revealPeriodEpochs: 1 });
  const v = st.registerNeuron({ name: 'val-1', role: 'validator', stake: 10000 });
  const m0 = st.registerNeuron({ name: 'miner-0', role: 'miner' });
  const m1 = st.registerNeuron({ name: 'miner-1', role: 'miner' });

  const uids = [m0.neuron.uid, m1.neuron.uid];
  const commit = st.commitWeights({ validatorUid: v.neuron.uid, uids, values: [0.6, 0.4], salt: [7, 8, 9] });
  assert.ok(commit.commitHash.startsWith('0x'));

  // Premature reveal must fail
  assert.throws(
    () => st.revealWeights({ validatorUid: v.neuron.uid, uids, values: [0.6, 0.4], salt: [7, 8, 9] }),
    /Premature reveal/i
  );

  // Advance 1 epoch
  st.advanceEpochs(1);

  // Tampered weights or salt must fail hash check
  assert.throws(
    () => st.revealWeights({ validatorUid: v.neuron.uid, uids, values: [0.9, 0.1], salt: [7, 8, 9] }),
    /hash mismatch/i
  );

  // Matching reveal succeeds and updates metagraph via Yuma Consensus
  const rev = st.revealWeights({ validatorUid: v.neuron.uid, uids, values: [0.6, 0.4], salt: [7, 8, 9] });
  assert.equal(rev.accepted, true);

  const snap = st.runEpoch();
  assert.equal(snap.simulation.invariants.conservationPassed, true);
  assert.ok(st.getMetagraph().neurons.find((n) => n.uid === m0.neuron.uid).incentive > 0.55);
});

test('MockSubtensor loopback JSON-RPC endpoint serves metagraph and RPC methods cleanly', async () => {
  const st = new MockSubtensor({ netuid: 9, tempo: 10 });
  st.registerNeuron({ name: 'val-rpc', role: 'validator', stake: 5000 });
  const url = await st.start();
  try {
    const mgRes = await fetch(`${url}/metagraph`);
    assert.equal(mgRes.status, 200);
    const mg = await mgRes.json();
    assert.equal(mg.netuid, 9);
    assert.equal(mg.neurons.length, 1);

    const rpcRes = await fetch(`${url}/rpc`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'subtensor_advanceBlocks', params: { blocks: 5 } }),
    });
    const rpcJson = await rpcRes.json();
    assert.equal(rpcJson.result.block, mg.block + 5);
  } finally {
    await st.stop();
  }
});

test('Loopback wire auditor passes hardened MockAxon and catches all 5 wire flaws on vulnerable MockAxon', async () => {
  const st = new MockSubtensor();
  const val = st.registerNeuron({ name: 'val-wire', role: 'validator', stake: 15000 });
  const hardened = new MockAxon({ name: 'hardened-axon', mode: 'hardened', maxPayloadBytes: 32_768 });
  const vulnerable = new MockAxon({ name: 'vulnerable-axon', mode: 'vulnerable' });
  hardened.allowValidator(val.neuron.hotkey, val.keypair.signingSecretHex, val.neuron.stake);

  const [hUrl, vUrl] = await Promise.all([hardened.start(), vulnerable.start()]);
  try {
    const hReport = await auditAxonEndpoint(hUrl, {
      hotkey: val.neuron.hotkey,
      signFn: (nonce, _hk, raw) => val.keypair.sign(nonce, raw),
      oversizedBytes: 40_000,
    });
    assert.equal(hReport.verdict, 'PASS');
    assert.equal(hReport.findingCount, 0);

    const vReport = await auditAxonEndpoint(vUrl, {
      hotkey: val.neuron.hotkey,
      signFn: (nonce, _hk, raw) => val.keypair.sign(nonce, raw),
      oversizedBytes: 40_000,
    });
    assert.equal(vReport.verdict, 'FAIL');
    const ids = new Set(vReport.findings.map((f) => f.ruleId));
    assert.ok(ids.has('BT-WIRE-001'));
    assert.ok(ids.has('BT-WIRE-002'));
    assert.ok(ids.has('BT-WIRE-003'));
    assert.ok(ids.has('BT-WIRE-004'));
    assert.ok(ids.has('BT-WIRE-005'));
  } finally {
    await Promise.all([hardened.stop(), vulnerable.stop()]);
  }
});

test('runLoopbackHarnessSuite completes full end-to-end deterministic CI check', async () => {
  const result = await runLoopbackHarnessSuite();
  assert.equal(result.passed, true, JSON.stringify(result.checks));
  assert.equal(result.checks.fastMinerQueryOk, true);
  assert.equal(result.checks.slowMinerTimeoutTriggered, true);
  assert.equal(result.checks.prematureRevealBlocked, true);
  assert.equal(result.checks.yumaConservationPassed, true);
  assert.equal(result.checks.hardenedAxonWireVerdict, 'PASS');
  assert.equal(result.checks.vulnerableAxonWireVerdict, 'FAIL');
});
