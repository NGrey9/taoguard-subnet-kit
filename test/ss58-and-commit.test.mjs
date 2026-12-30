import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  blake2b,
  bytesToHex,
  base58Encode,
  base58Decode,
  encodeSs58,
  validateSs58,
  deriveSyntheticSs58,
  calculateCommitReveal,
} from '../src/crypto-ss58.mjs';

test('pure-JS RFC 7693 Blake2b-512 matches OpenSSL across empty, short, and multi-block inputs', () => {
  const vectors = [
    '',
    'abc',
    'SS58PRE',
    'Bittensor Yuma Consensus deterministic test vector '.repeat(8), // > 256 bytes (multi-block)
  ];
  for (const input of vectors) {
    const actual = bytesToHex(blake2b(input, 64));
    const expected = crypto.createHash('blake2b512').update(input).digest('hex');
    assert.equal(actual, expected, `Blake2b-512 mismatch for input length ${input.length}`);
  }
});

test('Base58 encode/decode preserves leading zeros and round-trips arbitrary bytes', () => {
  const sample = new Uint8Array([0, 0, 42, 1, 255, 128, 64, 0, 99]);
  const encoded = base58Encode(sample);
  assert.ok(encoded.startsWith('11'));
  const decoded = base58Decode(encoded);
  assert.deepEqual(Array.from(decoded), Array.from(sample));
});

test('SS58 validates canonical Substrate Alice vector (prefix 42)', () => {
  const alice = '5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY';
  const res = validateSs58(alice, { expectedPrefix: 42 });
  assert.equal(res.valid, true);
  assert.equal(res.prefix, 42);
  assert.equal(res.bittensorCompatible, true);
  assert.equal(
    res.publicKeyHex,
    '0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d'
  );
  // Re-encoding the extracted pubkey must reproduce Alice identically
  assert.equal(encodeSs58(res.publicKeyHex, 42), alice);
});

test('SS58 rejects corrupted checksum and enforces expectedPrefix', () => {
  const valid = deriveSyntheticSs58('test-validator-ss58', 42);
  assert.equal(validateSs58(valid, { expectedPrefix: 42 }).valid, true);

  const corrupted = valid.slice(0, -1) + (valid.endsWith('1') ? '2' : '1');
  const badRes = validateSs58(corrupted, { expectedPrefix: 42 });
  assert.equal(badRes.valid, false);
  assert.equal(badRes.checksumValid, false);
  assert.match(badRes.error, /checksum mismatch/i);

  // Prefix 0 (Polkadot) vs expectedPrefix 42 (Bittensor)
  const polkadotAddr = deriveSyntheticSs58('test-validator-ss58', 0);
  const wrongNet = validateSs58(polkadotAddr, { expectedPrefix: 42 });
  assert.equal(wrongNet.checksumValid, true);
  assert.equal(wrongNet.valid, false);
  assert.match(wrongNet.error, /prefix mismatch/i);
});

test('SS58 round-trips extended 2-byte network prefixes (>= 64)', () => {
  const pubkey = crypto.randomBytes(32);
  const encoded = encodeSs58(pubkey, 256);
  const decoded = validateSs58(encoded, { expectedPrefix: 256 });
  assert.equal(decoded.valid, true);
  assert.equal(decoded.prefix, 256);
  assert.equal(decoded.publicKeyHex, '0x' + pubkey.toString('hex'));
});

test('calculateCommitReveal computes exact Subtensor tempo cadence and deterministic Blake2b-256 hash', () => {
  const hk = deriveSyntheticSs58('commit-reveal-val', 42);
  const planA = calculateCommitReveal({
    netuid: 1,
    currentBlock: 4500120,
    tempo: 360,
    revealPeriodEpochs: 2,
    hotkey: hk,
    uids: [0, 1, 2],
    weights: [0.5, 0.3, 0.2],
    salt: [11, 22, 33],
  });
  const planB = calculateCommitReveal({
    netuid: 1,
    currentBlock: 4500120,
    tempo: 360,
    revealPeriodEpochs: 2,
    hotkey: hk,
    uids: [0, 1, 2],
    weights: [0.5, 0.3, 0.2],
    salt: [11, 22, 33],
  });
  const planDifferentSalt = calculateCommitReveal({
    netuid: 1,
    currentBlock: 4500120,
    tempo: 360,
    revealPeriodEpochs: 2,
    hotkey: hk,
    uids: [0, 1, 2],
    weights: [0.5, 0.3, 0.2],
    salt: [11, 22, 34],
  });

  assert.equal(planA.commitHash, planB.commitHash);
  assert.notEqual(planA.commitHash, planDifferentSalt.commitHash);
  assert.equal(planA.tempoPlusOne, 361);
  assert.equal(planA.revealTargetEpoch, planA.currentEpoch + 2);
  assert.equal(planA.revealUnlockBlock, planA.nextEpochBlock + 361);
  assert.equal(planA.hotkeyValidation.valid, true);
  assert.equal(planA.quantizedWeightsU16[0], 32768);
});
