import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { auditSubnetCode, auditAxonEndpoint } from '../src/synapse-audit.mjs';
import { CODE_AUDIT_PRESETS } from '../src/presets.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

test('Static Synapse auditor catches all critical and high vulnerability classes in fixtures/vulnerable_subnet.py', () => {
  const vulnPath = path.join(ROOT, 'fixtures', 'vulnerable_subnet.py');
  const report = auditSubnetCode(fs.readFileSync(vulnPath, 'utf8'), { filename: 'vulnerable_subnet.py' });
  const ruleIds = new Set(report.findings.map((f) => f.ruleId));

  assert.equal(report.verdict, 'FAIL');
  assert.ok(report.counts.CRITICAL >= 3, 'Expected >= 3 CRITICAL findings');
  assert.ok(ruleIds.has('BT-SEC-001'), 'Missing BT-SEC-001 hardcoded mnemonic detection');
  assert.ok(ruleIds.has('BT-SEC-002'), 'Missing BT-SEC-002 unsafe deserialization detection');
  assert.ok(ruleIds.has('BT-SEC-003'), 'Missing BT-SEC-003 missing/permissive blacklist_fn detection');
  assert.ok(ruleIds.has('BT-SEC-004'), 'Missing BT-SEC-004 missing priority_fn detection');
  assert.ok(ruleIds.has('BT-SEC-005'), 'Missing BT-SEC-005 unbounded Synapse field detection');
  assert.ok(ruleIds.has('BT-SEC-006'), 'Missing BT-SEC-006 signature verification disabled detection');
  assert.ok(ruleIds.has('BT-SEC-007'), 'Missing BT-SEC-007 corrupted SS58 hotkey detection');
  assert.ok(ruleIds.has('BT-SEC-008'), 'Missing BT-SEC-008 missing dendrite timeout detection');
  assert.ok(ruleIds.has('BT-SEC-009'), 'Missing BT-SEC-009 unchecked nonce replay detection');
  assert.ok(ruleIds.has('BT-SEC-010'), 'Missing BT-SEC-010 unvalidated set_weights detection');
  assert.ok(ruleIds.has('BT-SEC-012'), 'Missing BT-SEC-012 missing deserialize() detection');
});

test('Static Synapse auditor produces 0 findings (0 false positives, grade A+) on fixtures/hardened_subnet.py', () => {
  const cleanPath = path.join(ROOT, 'fixtures', 'hardened_subnet.py');
  const report = auditSubnetCode(fs.readFileSync(cleanPath, 'utf8'), { filename: 'hardened_subnet.py' });
  assert.equal(report.findingCount, 0, `Unexpected false positives: ${JSON.stringify(report.findings)}`);
  assert.equal(report.verdict, 'PASS');
  assert.equal(report.grade, 'A+');
  assert.equal(report.securityScore, 100);
});

test('Built-in hardened code audit preset produces 0 findings and vulnerable preset fails', () => {
  const hardened = auditSubnetCode(CODE_AUDIT_PRESETS.hardened.code, { filename: 'hardened.py' });
  const vulnerable = auditSubnetCode(CODE_AUDIT_PRESETS.vulnerable.code, { filename: 'vulnerable.py' });
  assert.equal(hardened.findingCount, 0);
  assert.equal(hardened.verdict, 'PASS');
  assert.equal(vulnerable.verdict, 'FAIL');
  assert.ok(vulnerable.findingCount >= 8);
});

test('Static auditor detects raw 64-hex seed, yaml.load without SafeLoader, and wildcard CORS config', () => {
  const snippet = `
import yaml
hotkey_seed = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
cfg = yaml.load(raw_yaml)
app.add_middleware(allow_origins=["*"])
`;
  const report = auditSubnetCode(snippet, { filename: 'extra.py' });
  const ids = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ids.has('BT-SEC-001'));
  assert.ok(ids.has('BT-SEC-002'));
  assert.ok(ids.has('BT-SEC-011'));
});

test('Loopback wire auditor strictly refuses non-loopback hosts', async () => {
  await assert.rejects(
    () => auditAxonEndpoint('https://example.com/InferenceSynapse'),
    /Refusing to probe non-loopback host/i
  );
});

test('Optional Python 3 stdlib AST hook validates vulnerable vs hardened fixtures with zero pip deps', () => {
  const pyBin = process.platform === 'win32' ? 'python' : 'python3';
  const scriptPath = path.join(ROOT, 'src', 'py_ast_audit.py');
  const vulnPath = path.join(ROOT, 'fixtures', 'vulnerable_subnet.py');
  const cleanPath = path.join(ROOT, 'fixtures', 'hardened_subnet.py');

  const rVuln = spawnSync(pyBin, [scriptPath, vulnPath], { encoding: 'utf8' });
  assert.equal(rVuln.status, 0, rVuln.stderr);
  const parsedVuln = JSON.parse(rVuln.stdout);
  assert.equal(parsedVuln.syntaxValid, true);
  assert.ok(parsedVuln.findingCount >= 5);

  const rClean = spawnSync(pyBin, [scriptPath, cleanPath], { encoding: 'utf8' });
  assert.equal(rClean.status, 0, rClean.stderr);
  const parsedClean = JSON.parse(rClean.stdout);
  assert.equal(parsedClean.syntaxValid, true);
  assert.equal(parsedClean.findingCount, 0);
  assert.deepEqual(parsedClean.synapseClasses, ['HardenedInferenceSynapse']);
});
