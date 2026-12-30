#!/usr/bin/env node
/**
 * taoguard CLI — Zero-dependency Bittensor Subnet Testing, Security,
 * Yuma Consensus & Weight-Integrity DevKit.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditSubnetCode,
  simulateYumaEpoch,
  detectWeightCopying,
  validateSs58,
  encodeSs58,
  calculateCommitReveal,
  runLoopbackHarnessSuite,
  startStdioMcpServer,
  YUMA_PRESETS,
  CODE_AUDIT_PRESETS,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PY_AST_SCRIPT = path.resolve(__dirname, '..', 'src', 'py_ast_audit.py');

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq !== -1) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[tok.slice(2)] = next;
          i++;
        } else {
          flags[tok.slice(2)] = true;
        }
      }
    } else {
      positional.push(tok);
    }
  }
  return { flags, positional };
}

function runPythonAstHook(targetPath) {
  const candidates = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
  for (const bin of candidates) {
    const res = spawnSync(bin, [PY_AST_SCRIPT, targetPath], {
      encoding: 'utf8',
      timeout: 5000,
    });
    if (res.status === 0 && res.stdout) {
      return JSON.parse(res.stdout);
    }
  }
  return { engine: 'python3-stdlib-ast', available: false, error: 'Python 3 runtime not found on PATH' };
}

function printHelp() {
  console.log(`taoguard v1.0.0 — Zero-Dependency Bittensor Subnet DevKit

Usage:
  taoguard audit <file.py|--preset vulnerable|hardened> [--python-ast] [--json] [--strict]
  taoguard yuma [--preset healthy|weight_copying_cartel|single_whale_collusion|bond_oscillation_attack] [--file epochs.json] [--kappa 0.5] [--json]
  taoguard ss58 <address> [--prefix 42] [--json]
  taoguard ss58 --encode <32-byte-hex> [--prefix 42] [--json]
  taoguard commit-reveal [--netuid 1] [--block 4500120] [--tempo 360] [--reveal-epochs 1] [--json]
  taoguard mock-test [--json]
  taoguard mcp                     Start read-only stdio MCP server (Content-Length & newline JSON-RPC)
  taoguard presets [--json]        List all built-in Yuma & code audit presets
  taoguard demo                    Run full showcase across presets + loopback harness
`);
}

function printAuditReport(report) {
  console.log(`TaoGuard Synapse & Axon Security Audit — ${report.file}`);
  console.log(
    `Verdict: ${report.verdict} | Grade: ${report.grade} | Score: ${report.securityScore}/100 | Findings: ${report.findingCount} (C:${report.counts.CRITICAL} H:${report.counts.HIGH} M:${report.counts.MEDIUM} L:${report.counts.LOW})`
  );
  if (report.findings.length === 0) {
    console.log('  [OK] Zero security or contract issues detected.');
  } else {
    for (const f of report.findings) {
      console.log(`  [${f.severity}] ${f.ruleId} (line ${f.line}): ${f.title}`);
      console.log(`      Detail: ${f.detail}`);
      console.log(`      Fix:    ${f.remediation}`);
    }
  }
  if (report.pythonAst) {
    console.log(
      `  [Python AST Hook] syntaxValid=${report.pythonAst.syntaxValid} synapses=[${(report.pythonAst.synapseClasses ?? []).join(', ')}] findings=${report.pythonAst.findingCount ?? 0}`
    );
  }
}

function printYumaReport(name, analysis) {
  const latest = analysis.latestEpoch.simulation;
  console.log(`TaoGuard Yuma Consensus & Weight-Integrity Report — ${name}`);
  console.log(
    `Verdict: ${analysis.verdict} | Integrity Score: ${analysis.integrityScore}/100 | Epochs: ${analysis.epochsAnalyzed} | Anomalies: ${analysis.anomalyCount} | Conservation: ${latest.invariants.conservationPassed ? 'PASS' : 'FAIL'} (delta=${latest.invariants.conservationDeltaTao} TAO)`
  );
  console.log('  Miners (Latest Epoch):');
  for (const m of latest.miners) {
    console.log(
      `    UID ${String(m.uid).padEnd(3)} ${m.name.padEnd(14)} preRank=${m.preRank.toFixed(4)} consensus=${m.consensus.toFixed(4)} incentive=${m.incentive.toFixed(4)} emission=${m.emissionTao.toFixed(3)} TAO`
    );
  }
  console.log('  Validators (Latest Epoch):');
  for (const v of latest.validators) {
    console.log(
      `    UID ${String(v.uid).padEnd(3)} ${v.name.padEnd(18)} stake=${(v.stakeShare * 100).toFixed(1)}% trust=${v.validatorTrust.toFixed(3)} div=${v.dividend.toFixed(4)} emission=${v.emissionTao.toFixed(3)} TAO`
    );
  }
  if (analysis.anomalies.length === 0) {
    console.log('  [OK] Zero weight-copying, collusion, or bond-oscillation anomalies.');
  } else {
    console.log('  Detected Anomalies:');
    for (const a of analysis.anomalies) {
      console.log(`    [${a.severity}] ${a.id} (${a.type}): ${a.summary}`);
    }
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp();
    return 0;
  }

  const { flags, positional } = parseFlags(rest);
  const asJson = Boolean(flags.json);

  switch (cmd) {
    case 'audit': {
      let code;
      let filename;
      let filePath = null;
      if (flags.preset) {
        const preset = CODE_AUDIT_PRESETS[flags.preset];
        if (!preset) {
          console.error(`Unknown audit preset: ${flags.preset}. Use: vulnerable | hardened`);
          return 2;
        }
        code = preset.code;
        filename = preset.filename;
      } else if (positional[0]) {
        filePath = path.resolve(positional[0]);
        code = fs.readFileSync(filePath, 'utf8');
        filename = path.basename(filePath);
      } else {
        console.error('Provide a file path or --preset vulnerable|hardened');
        return 2;
      }
      const report = auditSubnetCode(code, { filename });
      if (flags['python-ast'] && filePath && filePath.endsWith('.py')) {
        report.pythonAst = runPythonAstHook(filePath);
      }
      if (asJson) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        printAuditReport(report);
      }
      if (flags.strict && report.findingCount > 0) return 1;
      return 0;
    }

    case 'yuma': {
      let epochs;
      let label;
      let baseParams = {};
      if (flags.file) {
        const raw = JSON.parse(fs.readFileSync(path.resolve(flags.file), 'utf8'));
        epochs = Array.isArray(raw) ? raw : raw.epochs;
        baseParams = raw.params ?? {};
        label = path.basename(flags.file);
      } else {
        const presetKey = flags.preset ?? 'healthy';
        const preset = YUMA_PRESETS[presetKey];
        if (!preset) {
          console.error(`Unknown Yuma preset: ${presetKey}. Available: ${Object.keys(YUMA_PRESETS).join(', ')}`);
          return 2;
        }
        epochs = preset.epochs;
        baseParams = preset.params;
        label = preset.name;
      }
      const yumaParams = { ...baseParams };
      if (flags.kappa) yumaParams.kappa = Number(flags.kappa);
      if (flags.emission) yumaParams.emissionTao = Number(flags.emission);
      const analysis = detectWeightCopying(epochs, { yumaParams });
      if (asJson) {
        console.log(JSON.stringify(analysis, null, 2));
      } else {
        printYumaReport(label, analysis);
      }
      return 0;
    }

    case 'ss58': {
      const prefix = flags.prefix !== undefined ? Number(flags.prefix) : 42;
      let result;
      if (flags.encode) {
        const encoded = encodeSs58(String(flags.encode), prefix);
        result = validateSs58(encoded, { expectedPrefix: prefix });
      } else {
        const addr = positional[0];
        if (!addr) {
          console.error('Provide an SS58 address or --encode <64-hex-pubkey>');
          return 2;
        }
        result = validateSs58(addr, { expectedPrefix: flags.prefix !== undefined ? prefix : null });
      }
      if (asJson) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(`SS58 Address: ${result.address}`);
        console.log(`Valid: ${result.valid ? 'YES' : 'NO'} | Prefix: ${result.prefix ?? 'N/A'} (${result.network ?? 'Unknown'})`);
        if (result.publicKeyHex) console.log(`Public Key:   ${result.publicKeyHex}`);
        if (result.actualChecksumHex) {
          console.log(`Checksum:     0x${result.actualChecksumHex} (expected 0x${result.expectedChecksumHex})`);
        }
        if (result.error) console.log(`Error:        ${result.error}`);
      }
      return result.valid ? 0 : 1;
    }

    case 'commit-reveal': {
      const uids = flags.uids ? String(flags.uids).split(',').map(Number) : [0, 1, 2];
      const weights = flags.weights ? String(flags.weights).split(',').map(Number) : [0.45, 0.35, 0.2];
      const salt = flags.salt ? String(flags.salt).split(',').map(Number) : [1337, 4242, 9001];
      const plan = calculateCommitReveal({
        netuid: flags.netuid !== undefined ? Number(flags.netuid) : 1,
        currentBlock: flags.block !== undefined ? Number(flags.block) : 4_500_120,
        tempo: flags.tempo !== undefined ? Number(flags.tempo) : 360,
        revealPeriodEpochs: flags['reveal-epochs'] !== undefined ? Number(flags['reveal-epochs']) : 1,
        hotkey: flags.hotkey ? String(flags.hotkey) : '',
        uids,
        weights,
        salt,
      });
      if (asJson) {
        console.log(JSON.stringify(plan, null, 2));
      } else {
        console.log(`Bittensor Commit-Reveal Plan (NetUID ${plan.netuid})`);
        console.log(`  Current Block: ${plan.currentBlock} (Epoch ${plan.currentEpoch}, ${plan.blocksUntilNextEpoch} blocks to next tempo)`);
        console.log(`  Reveal Window: Epoch ${plan.revealTargetEpoch} (Block ${plan.revealUnlockBlock}..${plan.revealExpiryBlock}, ~${plan.estMinutesUntilReveal} min)`);
        console.log(`  Weights (u16): [${plan.quantizedWeightsU16.join(', ')}]`);
        console.log(`  Commit Hash:   ${plan.commitHash}`);
      }
      return 0;
    }

    case 'mock-test': {
      const result = await runLoopbackHarnessSuite();
      if (asJson) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(`TaoGuard Zero-Cost Loopback Mock Subtensor + Axon Harness: ${result.passed ? 'PASS' : 'FAIL'}`);
        for (const [k, v] of Object.entries(result.checks)) {
          console.log(`  ${k}: ${v}`);
        }
      }
      return result.passed ? 0 : 1;
    }

    case 'mcp': {
      startStdioMcpServer(process.stdin, process.stdout);
      // Keep process alive until stdin closes
      await new Promise((resolve) => process.stdin.once('end', resolve));
      return 0;
    }

    case 'presets': {
      const summary = {
        yumaPresets: Object.values(YUMA_PRESETS).map((p) => ({ id: p.id, name: p.name, epochs: p.epochs.length })),
        codeAuditPresets: Object.values(CODE_AUDIT_PRESETS).map((p) => ({ id: p.id, name: p.name, filename: p.filename })),
      };
      if (asJson) {
        console.log(JSON.stringify(summary, null, 2));
      } else {
        console.log('Yuma Consensus Presets:');
        for (const p of summary.yumaPresets) console.log(`  - ${p.id}: ${p.name} (${p.epochs} epochs)`);
        console.log('Code Audit Presets:');
        for (const p of summary.codeAuditPresets) console.log(`  - ${p.id}: ${p.name} (${p.filename})`);
      }
      return 0;
    }

    case 'demo': {
      for (const preset of Object.values(YUMA_PRESETS)) {
        const analysis = detectWeightCopying(preset.epochs, { yumaParams: preset.params });
        printYumaReport(preset.name, analysis);
        console.log('');
      }
      for (const preset of Object.values(CODE_AUDIT_PRESETS)) {
        printAuditReport(auditSubnetCode(preset.code, { filename: preset.filename }));
        console.log('');
      }
      const mockRes = await runLoopbackHarnessSuite();
      console.log(`Loopback Harness Suite: ${mockRes.passed ? 'PASS' : 'FAIL'} (${JSON.stringify(mockRes.checks)})`);
      return mockRes.passed ? 0 : 1;
    }

    default:
      console.error(`Unknown command: ${cmd}`);
      printHelp();
      return 2;
  }
}

main()
  .then((code) => {
    if (code !== 0) process.exitCode = code;
  })
  .catch((err) => {
    console.error(`Fatal error: ${err.message}`);
    process.exitCode = 1;
  });
