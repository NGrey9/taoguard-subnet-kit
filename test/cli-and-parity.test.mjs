import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { generateDocsBundleSource } from '../scripts/build-docs-bundle.mjs';
import { auditSubnetCode, detectWeightCopying, validateSs58, YUMA_PRESETS, CODE_AUDIT_PRESETS } from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'taoguard.mjs');

function runCli(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 15_000,
  });
}

test('CLI audit command succeeds on hardened fixture with --strict and fails on vulnerable fixture with --strict', () => {
  const rClean = runCli(['audit', 'fixtures/hardened_subnet.py', '--strict', '--json']);
  assert.equal(rClean.status, 0, rClean.stderr);
  const cleanJson = JSON.parse(rClean.stdout);
  assert.equal(cleanJson.findingCount, 0);

  const rVuln = runCli(['audit', 'fixtures/vulnerable_subnet.py', '--strict', '--json']);
  assert.equal(rVuln.status, 1);
  const vulnJson = JSON.parse(rVuln.stdout);
  assert.ok(vulnJson.findingCount >= 8);

  const rPyAst = runCli(['audit', 'fixtures/hardened_subnet.py', '--python-ast', '--json']);
  assert.equal(rPyAst.status, 0, rPyAst.stderr);
  const pyAstJson = JSON.parse(rPyAst.stdout);
  assert.equal(pyAstJson.findingCount, 0);
  assert.equal(pyAstJson.pythonAst.syntaxValid, true);
  assert.equal(pyAstJson.pythonAst.findingCount, 0);
});

test('CLI yuma command runs cleanly across all 4 built-in presets and sample_epochs.json', () => {
  for (const presetId of Object.keys(YUMA_PRESETS)) {
    const res = runCli(['yuma', '--preset', presetId, '--json']);
    assert.equal(res.status, 0, `Preset ${presetId} failed: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.latestEpoch.simulation.invariants.conservationPassed, true);
  }

  const fileRes = runCli(['yuma', '--file', 'fixtures/sample_epochs.json', '--json']);
  assert.equal(fileRes.status, 0, fileRes.stderr);
  const fileJson = JSON.parse(fileRes.stdout);
  assert.ok(fileJson.anomalies.some((a) => a.type === 'WEIGHT_COPYING_LAG'));
});

test('CLI ss58, commit-reveal, presets, and mock-test commands succeed deterministically', () => {
  const rSs58 = runCli(['ss58', '5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY', '--prefix', '42', '--json']);
  assert.equal(rSs58.status, 0, rSs58.stderr);
  assert.equal(JSON.parse(rSs58.stdout).valid, true);

  const rCr = runCli(['commit-reveal', '--netuid', '1', '--block', '4500120', '--json']);
  assert.equal(rCr.status, 0, rCr.stderr);
  assert.ok(JSON.parse(rCr.stdout).commitHash.startsWith('0x'));

  const rPresets = runCli(['presets', '--json']);
  assert.equal(rPresets.status, 0, rPresets.stderr);
  assert.equal(JSON.parse(rPresets.stdout).yumaPresets.length, 4);

  const rMock = runCli(['mock-test', '--json']);
  assert.equal(rMock.status, 0, rMock.stderr);
  assert.equal(JSON.parse(rMock.stdout).passed, true);
});

test('docs/taoguard-core.mjs matches src/ byte-for-byte and executes with 100% behavioral parity', async () => {
  const bundlePath = path.join(ROOT, 'docs', 'taoguard-core.mjs');
  assert.ok(fs.existsSync(bundlePath), 'docs/taoguard-core.mjs must exist');
  const actual = fs.readFileSync(bundlePath, 'utf8').replace(/\r\n/g, '\n');
  const expected = generateDocsBundleSource();
  assert.equal(actual, expected, 'docs/taoguard-core.mjs drifted from src/ — run npm run build:docs');

  const docsCore = await import(pathToFileURL(bundlePath).href);
  // Behavioral parity check across Yuma, Synapse audit, and SS58
  const srcYuma = detectWeightCopying(YUMA_PRESETS.weight_copying_cartel.epochs, {
    yumaParams: YUMA_PRESETS.weight_copying_cartel.params,
  });
  const docYuma = docsCore.detectWeightCopying(docsCore.YUMA_PRESETS.weight_copying_cartel.epochs, {
    yumaParams: docsCore.YUMA_PRESETS.weight_copying_cartel.params,
  });
  assert.deepEqual(docYuma, srcYuma);

  const srcAudit = auditSubnetCode(CODE_AUDIT_PRESETS.vulnerable.code, { filename: 'v.py' });
  const docAudit = docsCore.auditSubnetCode(docsCore.CODE_AUDIT_PRESETS.vulnerable.code, { filename: 'v.py' });
  assert.deepEqual(docAudit, srcAudit);

  const alice = '5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY';
  assert.deepEqual(docsCore.validateSs58(alice, { expectedPrefix: 42 }), validateSs58(alice, { expectedPrefix: 42 }));
});
