/**
 * Bittensor Synapse & Axon Static + Loopback Wire-Level Security Auditor.
 *
 * Pure-JS static analyzer works identically in Node.js 22+ and browser Workbench.
 * Loopback wire-level auditor probes strictly 127.0.0.1 / localhost Axons.
 */

import { validateSs58, deriveSyntheticSs58 } from './crypto-ss58.mjs';

const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const SEVERITY_PENALTY = { CRITICAL: 28, HIGH: 16, MEDIUM: 8, LOW: 3 };

function lineNumberAt(source, index) {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source.charCodeAt(i) === 10) line++;
  }
  return line;
}

function getLineSnippet(lines, lineNum) {
  const raw = lines[Math.max(0, Math.min(lines.length - 1, lineNum - 1))] ?? '';
  return raw.trim().slice(0, 140);
}

function stripPythonComments(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    const prev = i > 0 ? line[i - 1] : '';
    if (ch === "'" && !inDouble && prev !== '\\') inSingle = !inSingle;
    else if (ch === '"' && !inSingle && prev !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) return line.slice(0, i);
  }
  return line;
}

function extractBlockByIndent(lines, startIdx) {
  const headerLine = lines[startIdx] ?? '';
  const baseIndent = headerLine.match(/^(\s*)/)?.[1].length ?? 0;
  const bodyLines = [];
  for (let i = startIdx + 1; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.trim() === '') {
      bodyLines.push({ lineNum: i + 1, text: ln });
      continue;
    }
    const indent = ln.match(/^(\s*)/)?.[1].length ?? 0;
    if (indent <= baseIndent) break;
    bodyLines.push({ lineNum: i + 1, text: ln });
  }
  return bodyLines;
}

function extractCallArguments(source, openParenIndex) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = openParenIndex; i < source.length; i++) {
    const ch = source[i];
    const prev = i > 0 ? source[i - 1] : '';
    if (ch === "'" && !inDouble && prev !== '\\') inSingle = !inSingle;
    else if (ch === '"' && !inSingle && prev !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) {
          return source.slice(openParenIndex + 1, i);
        }
      }
    }
  }
  return source.slice(openParenIndex + 1, Math.min(source.length, openParenIndex + 500));
}

/**
 * Audit Python or TypeScript Bittensor subnet source code statically.
 *
 * @param {string} source
 * @param {{ filename?: string }} [options]
 */
export function auditSubnetCode(source, options = {}) {
  const filename = options.filename ?? 'subnet.py';
  const text = String(source ?? '');
  const lines = text.split(/\r?\n/);
  const findings = [];
  const seenKeys = new Set();

  function addFinding({ ruleId, severity, title, line, snippet, detail, remediation }) {
    const key = `${ruleId}:${line}:${title}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push({
      ruleId,
      severity,
      title,
      file: filename,
      line,
      snippet: snippet ?? getLineSnippet(lines, line),
      detail,
      remediation,
    });
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-001: Hardcoded BIP39 mnemonics (12/24 words) or raw 64-hex seeds
  // ---------------------------------------------------------------------------
  const mnemonicRe =
    /(?:mnemonic|seed_phrase|coldkey_seed|hotkey_seed|secret_uri|wallet_seed|create_from_mnemonic|create_from_uri)\s*(?:=|\()\s*['"]([a-z]+(?:\s+[a-z]+){11,23})['"]/gi;
  for (const m of text.matchAll(mnemonicRe)) {
    const words = m[1].trim().split(/\s+/);
    if (words.length === 12 || words.length === 15 || words.length === 18 || words.length === 24) {
      addFinding({
        ruleId: 'BT-SEC-001',
        severity: 'CRITICAL',
        title: 'Hardcoded Bittensor Coldkey/Hotkey Mnemonic Seed',
        line: lineNumberAt(text, m.index),
        detail: `Detected a ${words.length}-word BIP39-style mnemonic literal embedded directly in source code.`,
        remediation: 'Load wallet keys from Bittensor encrypted keyfiles (~/.bittensor/wallets) or KMS/HSM environment injection; rotate any exposed coldkey/hotkey immediately.',
      });
    }
  }

  const rawHexSeedRe =
    /(?:coldkey_seed|hotkey_seed|private_key|secret_seed|raw_seed|create_from_seed)\s*(?:=|\()\s*['"](?:0x)?([0-9a-fA-F]{64})['"]/gi;
  for (const m of text.matchAll(rawHexSeedRe)) {
    addFinding({
      ruleId: 'BT-SEC-001',
      severity: 'CRITICAL',
      title: 'Hardcoded Raw 32-Byte Hex Seed / Private Key',
      line: lineNumberAt(text, m.index),
      detail: 'Detected a hardcoded 64-character hex private seed literal in subnet code.',
      remediation: 'Remove raw seeds from source control; use bt.wallet() encrypted coldkey/hotkey storage or ephemeral test key generation.',
    });
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-002: Unsafe deserialization / arbitrary code execution
  // ---------------------------------------------------------------------------
  const unsafeDeserPatterns = [
    { re: /\b(?:pickle|cPickle)\.(?:loads|load)\s*\(/g, label: 'pickle.load(s)' },
    { re: /\bmarshal\.loads\s*\(/g, label: 'marshal.loads()' },
    { re: /\beval\s*\(/g, label: 'eval()' },
    { re: /\bexec\s*\(/g, label: 'exec()' },
    { re: /\bsubprocess\.(?:Popen|run|call|check_output)\s*\([^)]*shell\s*=\s*True/g, label: 'subprocess(..., shell=True)' },
  ];
  for (const { re, label } of unsafeDeserPatterns) {
    for (const m of text.matchAll(re)) {
      const ln = lineNumberAt(text, m.index);
      const codeOnly = stripPythonComments(lines[ln - 1] ?? '');
      if (!re.test(codeOnly)) {
        re.lastIndex = 0;
        continue;
      }
      re.lastIndex = 0;
      addFinding({
        ruleId: 'BT-SEC-002',
        severity: 'CRITICAL',
        title: `Unsafe Deserialization or Code Execution (${label})`,
        line: ln,
        detail: `Use of ${label} inside subnet miner/validator code enables Remote Code Execution (RCE) from untrusted Synapse payloads.`,
        remediation: 'Replace with strict JSON/Pydantic schema validation, safetensors, or torch.load(..., weights_only=True); never execute untrusted strings.',
      });
    }
  }

  // torch.load(...) without weights_only=True, or yaml.load(...) without SafeLoader
  for (const m of text.matchAll(/\btorch\.load\s*\(/g)) {
    const ln = lineNumberAt(text, m.index);
    const args = extractCallArguments(text, m.index + m[0].length - 1);
    if (!/\bweights_only\s*=\s*True\b/.test(args)) {
      addFinding({
        ruleId: 'BT-SEC-002',
        severity: 'CRITICAL',
        title: 'Unsafe torch.load() Without weights_only=True',
        line: ln,
        detail: 'torch.load() defaults to pickle deserialization when weights_only=True is omitted, allowing arbitrary code execution via malicious checkpoints or payloads.',
        remediation: 'Pass weights_only=True to torch.load() or use safetensors for tensor transport.',
      });
    }
  }

  for (const m of text.matchAll(/\byaml\.load\s*\(/g)) {
    const ln = lineNumberAt(text, m.index);
    const args = extractCallArguments(text, m.index + m[0].length - 1);
    if (!/\b(?:SafeLoader|CSafeLoader)\b/.test(args)) {
      addFinding({
        ruleId: 'BT-SEC-002',
        severity: 'CRITICAL',
        title: 'Unsafe yaml.load() Without SafeLoader',
        line: ln,
        detail: 'yaml.load() without SafeLoader can instantiate arbitrary Python objects.',
        remediation: 'Use yaml.safe_load() or pass Loader=yaml.SafeLoader.',
      });
    }
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-003 & BT-SEC-004 & BT-SEC-006: Axon attach guards (blacklist, priority, verify)
  // ---------------------------------------------------------------------------
  for (const m of text.matchAll(/\b\w*axon\w*\.attach\s*\(/gi)) {
    const ln = lineNumberAt(text, m.index);
    const args = extractCallArguments(text, m.index + m[0].length - 1);
    const hasBlacklist = /\bblacklist_fn\s*=\s*(?!None\b)[A-Za-z0-9_.]+/.test(args);
    const hasPriority = /\bpriority_fn\s*=\s*(?!None\b)[A-Za-z0-9_.]+/.test(args);
    const verifyDisabled = /\bverify_fn\s*=\s*None\b|\bverify\s*=\s*False\b/.test(args);

    if (!hasBlacklist) {
      addFinding({
        ruleId: 'BT-SEC-003',
        severity: 'HIGH',
        title: 'Axon Endpoint Missing blacklist_fn Guard',
        line: ln,
        detail: 'axon.attach() does not bind a non-null blacklist_fn, permitting unregistered or zero-stake dendrites to invoke miner compute.',
        remediation: 'Attach a blacklist_fn that rejects unregistered hotkeys, requires validator_permit or minimum stake, and checks dendrite hotkey validity.',
      });
    }
    if (!hasPriority) {
      addFinding({
        ruleId: 'BT-SEC-004',
        severity: 'HIGH',
        title: 'Axon Endpoint Missing priority_fn Guard',
        line: ln,
        detail: 'axon.attach() omits priority_fn, allowing low-stake attackers to starve high-stake validators in the Axon queue.',
        remediation: 'Attach a priority_fn returning metagraph stake (e.g. float(self.metagraph.S[uid])) so high-stake validators receive scheduling priority.',
      });
    }
    if (verifyDisabled) {
      addFinding({
        ruleId: 'BT-SEC-006',
        severity: 'HIGH',
        title: 'Axon Dendrite Signature Verification Disabled',
        line: ln,
        detail: 'Signature verification is disabled on axon.attach(), allowing spoofed dendrite hotkeys.',
        remediation: 'Remove verify=False / verify_fn=None and keep Bittensor cryptographic dendrite signature verification enabled.',
      });
    }
  }

  // Also inspect explicit `def blacklist...` functions that unconditionally allow all requests
  for (let i = 0; i < lines.length; i++) {
    const fnMatch = lines[i].match(/^\s*(?:async\s+)?def\s+(blacklist\w*)\s*\(/);
    if (fnMatch) {
      const body = extractBlockByIndent(lines, i);
      const bodyText = body.map((b) => stripPythonComments(b.text)).join('\n');
      const hasGuard = /\b(?:metagraph|hotkeys|validator_permit|stake|S\[|if\s+|return\s+\(?\s*True\b)/.test(bodyText);
      const returnsFalse = /\breturn\s+\(?\s*False\b/.test(bodyText);
      if (returnsFalse && !hasGuard) {
        addFinding({
          ruleId: 'BT-SEC-003',
          severity: 'HIGH',
          title: `Permissive ${fnMatch[1]}() Always Returns False`,
          line: i + 1,
          detail: `${fnMatch[1]}() unconditionally returns False without verifying hotkey registration, validator permit, or minimum stake.`,
          remediation: 'Check synapse.dendrite.hotkey against self.metagraph.hotkeys and enforce minimum stake / validator_permit before returning False.',
        });
      }
    }

    const verifyFnMatch = lines[i].match(/^\s*(?:async\s+)?def\s+(verify\w*)\s*\(/);
    if (verifyFnMatch) {
      const body = extractBlockByIndent(lines, i);
      const bodyText = body.map((b) => stripPythonComments(b.text)).join('\n').trim();
      if (/^(?:pass|return\s+(?:None|True))\s*$/.test(bodyText)) {
        addFinding({
          ruleId: 'BT-SEC-006',
          severity: 'HIGH',
          title: `No-Op ${verifyFnMatch[1]}() Bypasses Signature Verification`,
          line: i + 1,
          detail: `${verifyFnMatch[1]}() is a no-op stub that skips dendrite signature and nonce validation.`,
          remediation: 'Delegate to Bittensor default_verify or verify sr25519 signature, hotkey checksum, and strictly increasing bt_header_dendrite_nonce.',
        });
      }
    }
  }

  // Standalone verify=False or no_verify=True
  for (const m of text.matchAll(/\b(?:no_verify\s*=\s*True|verify_signature\s*=\s*False)\b/g)) {
    addFinding({
      ruleId: 'BT-SEC-006',
      severity: 'HIGH',
      title: 'Signature Verification Explicitly Bypassed',
      line: lineNumberAt(text, m.index),
      detail: 'Axon or Synapse verification flag explicitly bypasses cryptographic authentication.',
      remediation: 'Enable signature verification in all non-local environments.',
    });
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-005 & BT-SEC-012: Unbounded Synapse fields (OOM DoS) & missing deserialize()
  // ---------------------------------------------------------------------------
  for (let i = 0; i < lines.length; i++) {
    const clsMatch = lines[i].match(/^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*Synapse[^)]*)\)\s*:/);
    if (!clsMatch) continue;
    const className = clsMatch[1];
    const body = extractBlockByIndent(lines, i);
    const bodyJoined = body.map((b) => stripPythonComments(b.text)).join('\n');

    // Check if class defines a validator checking len(...) / size bounds
    const validatorBoundedFields = new Set();
    const valRe = /@(?:field_validator|validator)\s*\(([^)]+)\)/g;
    for (const vm of bodyJoined.matchAll(valRe)) {
      const argStr = vm[1];
      for (const fm of argStr.matchAll(/['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g)) {
        validatorBoundedFields.add(fm[1]);
      }
    }
    const hasLengthValidator = /\blen\s*\(|\bmax_bytes\b|\bMAX_/.test(bodyJoined);

    for (const b of body) {
      const code = stripPythonComments(b.text).trim();
      if (!code || code.startsWith('def ') || code.startsWith('async def ') || code.startsWith('@')) continue;
      // Match Pydantic typed fields like `prompt: str = ""` or `embeddings: List[float] = []` or `payload: bytes`
      const fieldMatch = code.match(
        /^([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(Optional\[)?\s*(List|list|Dict|dict|str|bytes|bytearray|Any|torch\.Tensor|bt\.Tensor)\b(.*)$/
      );
      if (!fieldMatch) continue;
      const fieldName = fieldMatch[1];
      const fieldType = fieldMatch[3];
      const rest = fieldMatch[4] ?? '';
      const hasInlineBound =
        /\b(?:max_length|max_items|max_bytes|le|lt)\s*=|\b(?:conlist|constr|conbytes)\s*\(/.test(rest) ||
        (validatorBoundedFields.has(fieldName) && hasLengthValidator);

      if (!hasInlineBound) {
        addFinding({
          ruleId: 'BT-SEC-005',
          severity: 'HIGH',
          title: `Unbounded Synapse Field "${className}.${fieldName}" (${fieldType})`,
          line: b.lineNum,
          snippet: code,
          detail: `Synapse field "${fieldName}" accepts unbounded ${fieldType} data without max_length/max_items or @field_validator bounds, exposing miners/validators to OOM DoS payloads.`,
          remediation: `Constrain "${fieldName}" with Pydantic Field(..., max_length=...) or @field_validator length checks and enforce Axon max request body size.`,
        });
      }
    }

    if (!/\bdef\s+deserialize\s*\(\s*self\b/.test(bodyJoined)) {
      addFinding({
        ruleId: 'BT-SEC-012',
        severity: 'LOW',
        title: `Synapse "${className}" Missing deserialize(self) Contract`,
        line: i + 1,
        detail: `Synapse subclass "${className}" does not override deserialize(self), leaving output extraction implicit.`,
        remediation: `Implement def deserialize(self) on ${className} to return only validated, sanitized response fields.`,
      });
    }
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-007: Invalid or corrupted SS58 hotkey/coldkey literals in code
  // ---------------------------------------------------------------------------
  const ss58CandidateRe = /['"](5[1-9A-HJ-NP-Za-km-z]{45,48})['"]/g;
  for (const m of text.matchAll(ss58CandidateRe)) {
    const candidate = m[1];
    const check = validateSs58(candidate, { expectedPrefix: 42 });
    if (!check.valid) {
      addFinding({
        ruleId: 'BT-SEC-007',
        severity: 'HIGH',
        title: 'Invalid or Corrupted SS58 Hotkey/Coldkey Checksum',
        line: lineNumberAt(text, m.index),
        detail: `Embedded SS58 address "${candidate.slice(0, 12)}...${candidate.slice(-6)}" failed validation: ${check.error}.`,
        remediation: 'Replace with a valid prefix-42 Bittensor SS58 address verified via Blake2b-512 checksum.',
      });
    }
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-008: Missing Dendrite timeout on forward/query calls
  // ---------------------------------------------------------------------------
  for (const m of text.matchAll(/\bdendrite(?:\.(?:forward|query|call))?\s*\(/g)) {
    const ln = lineNumberAt(text, m.index);
    const codeLine = stripPythonComments(lines[ln - 1] ?? '');
    if (/\bdef\s+|\bclass\s+|\bbt\.dendrite\s*\(|\bbittensor\.dendrite\s*\(/.test(codeLine)) continue;
    const args = extractCallArguments(text, m.index + m[0].length - 1);
    if (!/\btimeout\s*=/.test(args)) {
      addFinding({
        ruleId: 'BT-SEC-008',
        severity: 'MEDIUM',
        title: 'Dendrite Query Missing Explicit timeout Parameter',
        line: ln,
        detail: 'Dendrite request omits an explicit timeout= bound, enabling slow-loris miners to stall validator scoring loops.',
        remediation: 'Always pass a strict timeout (e.g. timeout=12.0) on dendrite.forward() / dendrite.query() calls.',
      });
    }
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-009: Missing monotonic nonce check when inspecting Axon nonce headers
  // ---------------------------------------------------------------------------
  if (/bt_header_(?:axon|dendrite)_nonce/.test(text)) {
    const hasMonotonicCheck =
      /(?:last_nonce|prev_nonce|seen_nonce|nonce_cache|nonce_window|monotonic|<=|replay)/i.test(text);
    if (!hasMonotonicCheck) {
      const m = text.match(/bt_header_(?:axon|dendrite)_nonce/);
      addFinding({
        ruleId: 'BT-SEC-009',
        severity: 'MEDIUM',
        title: 'Axon Nonce Header Read Without Monotonic Replay Guard',
        line: lineNumberAt(text, m.index),
        detail: 'Code reads bt_header_*_nonce without enforcing strictly monotonic per-hotkey nonce tracking or replay-window expiry.',
        remediation: 'Track the latest accepted nonce per dendrite hotkey and reject requests where nonce <= last_nonce or outside acceptable clock skew.',
      });
    }
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-010: Unnormalized / NaN-unchecked set_weights or commit_weights
  // ---------------------------------------------------------------------------
  for (const m of text.matchAll(/\bsubtensor\.(?:set_weights|commit_weights)\s*\(/g)) {
    const ln = lineNumberAt(text, m.index);
    const windowStart = Math.max(0, m.index - 650);
    const preceding = text.slice(windowStart, m.index);
    const hasSafety =
      /\b(?:process_weights_for_netuid|convert_weights_and_uids_for_emit|isfinite|isnan|nan_to_num|normalize)\b/i.test(
        preceding
      );
    if (!hasSafety) {
      addFinding({
        ruleId: 'BT-SEC-010',
        severity: 'MEDIUM',
        title: 'Unvalidated Validator Weight Submission',
        line: ln,
        detail: 'subtensor.set_weights / commit_weights called without prior NaN/Inf sanitization or process_weights_for_netuid normalization.',
        remediation: 'Validate weights with np.isfinite / torch.isfinite and normalize via bt.utils.weight_utils.process_weights_for_netuid before submission.',
      });
    }
  }

  // ---------------------------------------------------------------------------
  // BT-SEC-011: Insecure Axon server configuration (wildcard CORS / SSL disabled / debug)
  // ---------------------------------------------------------------------------
  const configPatterns = [
    { re: /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/g, msg: 'Wildcard CORS allow_origins=["*"] on Axon server' },
    { re: /\bverify_ssl\s*=\s*False\b/g, msg: 'TLS certificate verification disabled (verify_ssl=False)' },
    { re: /\b(?:axon|app)\.(?:run|serve)\s*\([^)]*debug\s*=\s*True/g, msg: 'Debug mode enabled on Axon server' },
  ];
  for (const { re, msg } of configPatterns) {
    for (const m of text.matchAll(re)) {
      addFinding({
        ruleId: 'BT-SEC-011',
        severity: 'MEDIUM',
        title: 'Insecure Axon Transport / Server Configuration',
        line: lineNumberAt(text, m.index),
        detail: msg,
        remediation: 'Disable debug mode, enforce TLS verification, and restrict CORS origins on production Axon deployments.',
      });
    }
  }

  // Sort findings by severity desc, then line asc
  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    return sevDiff !== 0 ? sevDiff : a.line - b.line;
  });

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_PENALTY[f.severity] ?? 5), 0);
  const securityScore = Math.max(0, 100 - penalty);
  const grade =
    findings.length === 0
      ? 'A+'
      : securityScore >= 85
        ? 'A'
        : securityScore >= 70
          ? 'B'
          : securityScore >= 50
            ? 'C'
            : securityScore >= 30
              ? 'D'
              : 'F';
  const verdict = counts.CRITICAL > 0 ? 'FAIL' : counts.HIGH > 0 ? 'WARN' : 'PASS';

  return {
    file: filename,
    verdict,
    grade,
    securityScore,
    linesAnalyzed: lines.length,
    findingCount: findings.length,
    counts,
    findings,
  };
}

/**
 * Safety check ensuring wire-level Axon probing NEVER targets non-loopback addresses.
 */
function assertLoopbackUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '[::1]' && host !== '::1') {
    throw new Error(
      `Refusing to probe non-loopback host "${host}". Loopback wire auditor only targets 127.0.0.1 / localhost.`
    );
  }
  return parsed;
}

/**
 * Wire-level loopback Bittensor Axon security & protocol contract auditor.
 * Probes strictly loopback (127.0.0.1 / localhost) Axon endpoints for:
 *  - BT-WIRE-001: Accepts unsigned Synapse requests
 *  - BT-WIRE-002: Accepts replayed or non-monotonic bt_header_dendrite_nonce
 *  - BT-WIRE-003: Accepts invalid SS58 checksum in bt_header_dendrite_hotkey
 *  - BT-WIRE-004: Accepts oversized Synapse payload without 413/400 guard
 *  - BT-WIRE-005: Leaks 500 stack trace on malformed JSON Synapse
 *
 * @param {string} endpointUrl e.g. http://127.0.0.1:41234/InferenceSynapse
 * @param {{ signFn?: (nonce:string, hotkey:string, body:string)=>string, hotkey?: string, oversizedBytes?: number }} [options]
 */
export async function auditAxonEndpoint(endpointUrl, options = {}) {
  assertLoopbackUrl(endpointUrl);
  const hotkey = options.hotkey ?? deriveSyntheticSs58('wire-auditor-dendrite', 42);
  const signFn = options.signFn ?? ((nonce, hk) => `sig:${hk.slice(0, 10)}:${nonce}`);
  const oversizedBytes = options.oversizedBytes ?? 140_000;
  const findings = [];
  const probes = [];

  async function sendProbe(name, headers, bodyStr) {
    const res = await fetch(endpointUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: bodyStr,
    });
    const text = await res.text();
    probes.push({ name, status: res.status, responseBytes: text.length });
    return { status: res.status, text };
  }

  // Probe 1: Unsigned request (missing signature & hotkey)
  const validBody = JSON.stringify({ prompt: 'ping', max_tokens: 16 });
  const p1 = await sendProbe('unsigned_request', {}, validBody);
  if (p1.status >= 200 && p1.status < 300) {
    findings.push({
      ruleId: 'BT-WIRE-001',
      severity: 'CRITICAL',
      title: 'Axon Accepted Unsigned Synapse Request',
      detail: `Endpoint returned HTTP ${p1.status} without bt_header_dendrite_signature or bt_header_dendrite_hotkey.`,
      remediation: 'Require valid Bittensor dendrite headers and cryptographic signature verification before forwarding Synapse.',
    });
  }

  // Probe 2: Monotonic Nonce & Replay Protection
  const n1 = String(Date.now() * 1000 + 10);
  const sig1 = signFn(n1, hotkey, validBody);
  const p2a = await sendProbe(
    'signed_baseline',
    {
      bt_header_dendrite_hotkey: hotkey,
      bt_header_dendrite_nonce: n1,
      bt_header_dendrite_signature: sig1,
    },
    validBody
  );

  // Replay exact same nonce
  const p2b = await sendProbe(
    'nonce_replay',
    {
      bt_header_dendrite_hotkey: hotkey,
      bt_header_dendrite_nonce: n1,
      bt_header_dendrite_signature: sig1,
    },
    validBody
  );
  // Decreasing nonce
  const nPrev = String(Number(n1) - 5);
  const p2c = await sendProbe(
    'nonce_decreasing',
    {
      bt_header_dendrite_hotkey: hotkey,
      bt_header_dendrite_nonce: nPrev,
      bt_header_dendrite_signature: signFn(nPrev, hotkey, validBody),
    },
    validBody
  );

  if ((p2b.status >= 200 && p2b.status < 300) || (p2c.status >= 200 && p2c.status < 300)) {
    findings.push({
      ruleId: 'BT-WIRE-002',
      severity: 'HIGH',
      title: 'Axon Vulnerable to Nonce Replay / Non-Monotonic Nonce',
      detail: `Baseline HTTP ${p2a.status}; replayed nonce HTTP ${p2b.status}, decreasing nonce HTTP ${p2c.status}.`,
      remediation: 'Enforce strictly increasing per-hotkey bt_header_dendrite_nonce and reject replayed/stale nonces with 401/403/409.',
    });
  }

  // Probe 3: Corrupted SS58 hotkey checksum
  const corruptedHotkey = hotkey.slice(0, -1) + (hotkey.endsWith('1') ? '2' : '1');
  const n3 = String(Number(n1) + 20);
  const p3 = await sendProbe(
    'corrupted_ss58_hotkey',
    {
      bt_header_dendrite_hotkey: corruptedHotkey,
      bt_header_dendrite_nonce: n3,
      bt_header_dendrite_signature: signFn(n3, corruptedHotkey, validBody),
    },
    validBody
  );
  if (p3.status >= 200 && p3.status < 300) {
    findings.push({
      ruleId: 'BT-WIRE-003',
      severity: 'HIGH',
      title: 'Axon Accepted Corrupted SS58 Hotkey Header',
      detail: `Endpoint returned HTTP ${p3.status} for a dendrite hotkey failing Blake2b-512 SS58 checksum validation.`,
      remediation: 'Validate SS58 checksum and metagraph membership of bt_header_dendrite_hotkey prior to request dispatch.',
    });
  }

  // Probe 4: Oversized Synapse payload (OOM DoS guard)
  const n4 = String(Number(n1) + 30);
  const hugeBody = JSON.stringify({ prompt: 'A'.repeat(oversizedBytes), max_tokens: 16 });
  const p4 = await sendProbe(
    'oversized_payload',
    {
      bt_header_dendrite_hotkey: hotkey,
      bt_header_dendrite_nonce: n4,
      bt_header_dendrite_signature: signFn(n4, hotkey, hugeBody),
    },
    hugeBody
  );
  if (p4.status >= 200 && p4.status < 300) {
    findings.push({
      ruleId: 'BT-WIRE-004',
      severity: 'HIGH',
      title: 'Axon Missing Oversized Payload Protection (OOM DoS)',
      detail: `Endpoint accepted a ${hugeBody.length}-byte Synapse payload with HTTP ${p4.status} instead of 413/400.`,
      remediation: 'Enforce strict Content-Length / streaming byte cap on the Axon server and reject oversized payloads with HTTP 413.',
    });
  }

  // Probe 5: Malformed JSON Synapse error handling
  const n5 = String(Number(n1) + 40);
  const badJson = '{"prompt": [unclosed_synapse';
  const p5 = await sendProbe(
    'malformed_synapse',
    {
      bt_header_dendrite_hotkey: hotkey,
      bt_header_dendrite_nonce: n5,
      bt_header_dendrite_signature: signFn(n5, hotkey, badJson),
    },
    badJson
  );
  if (p5.status >= 500 || /Traceback|SyntaxError:\s+Unexpected/i.test(p5.text)) {
    findings.push({
      ruleId: 'BT-WIRE-005',
      severity: 'MEDIUM',
      title: 'Axon Returned 5xx or Stack Trace on Malformed Synapse',
      detail: `Malformed Synapse triggered HTTP ${p5.status} instead of structured 400/422 validation error.`,
      remediation: 'Catch Synapse parse errors cleanly and return HTTP 400/422 without leaking internal stack traces.',
    });
  }

  const verdict = findings.some((f) => f.severity === 'CRITICAL')
    ? 'FAIL'
    : findings.length > 0
      ? 'WARN'
      : 'PASS';

  return {
    endpoint: endpointUrl,
    verdict,
    probesExecuted: probes.length,
    probes,
    findingCount: findings.length,
    findings,
  };
}
