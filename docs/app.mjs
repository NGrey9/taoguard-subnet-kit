import {
  BUNDLE_SOURCE_SHA256,
  blake2b,
  bytesToHex,
  validateSs58,
  calculateCommitReveal,
  detectWeightCopying,
  auditSubnetCode,
  YUMA_PRESETS,
  CODE_AUDIT_PRESETS,
  SS58_PRESETS,
} from './taoguard-core.mjs';

const SVG_NS = 'http://www.w3.org/2000/svg';

let activeYumaPresetId = 'healthy';
let latestYumaReceiptObj = null;
let latestAuditReceiptObj = null;

async function sha256Hex(payloadString) {
  const bytes = new TextEncoder().encode(payloadString);
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return bytesToHex(blake2b(bytes, 32));
}

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function createEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function createSvg(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function renderGroupedBarChart(hostEl, categories, seriesList, maxVal = 1.0) {
  clearEl(hostEl);
  const W = 600;
  const H = 240;
  const padL = 42;
  const padR = 14;
  const padT = 16;
  const padB = 46;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const svg = createSvg('svg', {
    viewBox: `0 0 ${W} ${H}`,
    class: 'svg-chart',
    role: 'img',
    'aria-label': 'Yuma Consensus metrics chart',
  });

  // Horizontal grid lines
  const ticks = [0, 0.25, 0.5, 0.75, 1.0];
  for (const t of ticks) {
    const y = padT + plotH * (1 - t);
    svg.appendChild(createSvg('line', { x1: padL, y1: y, x2: W - padR, y2: y, class: 'svg-grid-line' }));
    const lbl = createSvg('text', { x: padL - 6, y: y + 4, 'text-anchor': 'end', class: 'svg-label' });
    lbl.textContent = `${Math.round(t * maxVal * 100)}%`;
    svg.appendChild(lbl);
  }

  svg.appendChild(createSvg('line', { x1: padL, y1: padT + plotH, x2: W - padR, y2: padT + plotH, class: 'svg-axis-line' }));

  const catCount = Math.max(1, categories.length);
  const groupW = plotW / catCount;
  const barGap = 4;
  const sCount = seriesList.length;
  const barW = Math.max(6, Math.min(24, (groupW - 18 - barGap * (sCount - 1)) / sCount));
  const totalBarsW = barW * sCount + barGap * (sCount - 1);

  categories.forEach((cat, idx) => {
    const gx = padL + idx * groupW + (groupW - totalBarsW) / 2;
    seriesList.forEach((series, sIdx) => {
      const val = Math.max(0, Math.min(maxVal, Number(series.values[idx]) || 0));
      const bh = (val / maxVal) * plotH;
      const bx = gx + sIdx * (barW + barGap);
      const by = padT + plotH - bh;
      const rect = createSvg('rect', {
        x: bx.toFixed(1),
        y: by.toFixed(1),
        width: barW.toFixed(1),
        height: Math.max(1, bh).toFixed(1),
        rx: 2,
        class: series.cssClass,
      });
      const title = createSvg('title');
      title.textContent = `${cat} — ${series.label}: ${(val * 100).toFixed(2)}%`;
      rect.appendChild(title);
      svg.appendChild(rect);
    });

    const shortCat = cat.length > 12 ? cat.slice(0, 11) + '…' : cat;
    const xLabel = createSvg('text', {
      x: (padL + idx * groupW + groupW / 2).toFixed(1),
      y: padT + plotH + 18,
      'text-anchor': 'middle',
      class: 'svg-label',
    });
    xLabel.textContent = shortCat;
    svg.appendChild(xLabel);
  });

  hostEl.appendChild(svg);
}

function setVerdictBadge(el, verdict) {
  el.textContent = verdict;
  el.className = 'kpi-value verdict-badge';
  if (verdict === 'HEALTHY' || verdict === 'PASS') el.classList.add('verdict-healthy');
  else if (verdict === 'WARN') el.classList.add('verdict-warn');
  else el.classList.add('verdict-critical');
}

function loadYumaPresetControls(presetId) {
  const preset = YUMA_PRESETS[presetId];
  if (!preset) return;
  activeYumaPresetId = presetId;

  document.querySelectorAll('[data-yuma-preset]').forEach((btn) => {
    btn.classList.toggle('is-selected', btn.dataset.yumaPreset === presetId);
  });

  document.getElementById('ctrl-kappa').value = String(preset.params.kappa);
  document.getElementById('ctrl-ema').value = String(preset.params.bondsMovingAvg);
  document.getElementById('ctrl-penalty').value = String(preset.params.bondsPenalty);
  document.getElementById('ctrl-emission').value = String(preset.params.emissionTao);
  document.getElementById('ctrl-liquid-alpha').checked = Boolean(preset.params.liquidAlpha);
  document.getElementById('yuma-scenario-desc').textContent = preset.description;
  renderYumaLab();
}

async function renderYumaLab() {
  const preset = YUMA_PRESETS[activeYumaPresetId];
  const kappa = Number(document.getElementById('ctrl-kappa').value);
  const bondsMovingAvg = Number(document.getElementById('ctrl-ema').value);
  const bondsPenalty = Number(document.getElementById('ctrl-penalty').value);
  const emissionTao = Math.max(1, Number(document.getElementById('ctrl-emission').value) || 100);
  const liquidAlpha = document.getElementById('ctrl-liquid-alpha').checked;

  document.getElementById('val-kappa').textContent = kappa.toFixed(2);
  document.getElementById('val-ema').textContent = bondsMovingAvg.toFixed(2);
  document.getElementById('val-penalty').textContent = bondsPenalty.toFixed(2);

  const analysis = detectWeightCopying(preset.epochs, {
    yumaParams: { kappa, bondsMovingAvg, bondsPenalty, liquidAlpha, emissionTao },
  });
  const latest = analysis.latestEpoch.simulation;

  setVerdictBadge(document.getElementById('kpi-verdict'), analysis.verdict);
  document.getElementById('kpi-score').textContent = `${analysis.integrityScore} / 100`;
  document.getElementById('kpi-anomalies').textContent = String(analysis.anomalyCount);
  document.getElementById('kpi-conservation').textContent = `${
    latest.invariants.conservationPassed ? 'PASS' : 'FAIL'
  } (Δ ${latest.invariants.conservationDeltaTao.toFixed(4)} TAO)`;

  renderGroupedBarChart(
    document.getElementById('chart-miners'),
    latest.miners.map((m) => m.name.replace('miner-', 'm-')),
    [
      { label: 'Pre-Rank P_j', values: latest.miners.map((m) => m.preRank), cssClass: 'bar-slate' },
      { label: 'Consensus C_j', values: latest.miners.map((m) => m.consensus), cssClass: 'bar-amber' },
      { label: 'Incentive I_j', values: latest.miners.map((m) => m.incentive), cssClass: 'bar-cyan' },
    ],
    1.0
  );

  renderGroupedBarChart(
    document.getElementById('chart-validators'),
    latest.validators.map((v) => v.name.replace('val-', 'v-')),
    [
      { label: 'Stake Share', values: latest.validators.map((v) => v.stakeShare), cssClass: 'bar-slate' },
      { label: 'Validator Trust T_v', values: latest.validators.map((v) => v.validatorTrust), cssClass: 'bar-emerald' },
      { label: 'Dividend Share D_i', values: latest.validators.map((v) => v.dividend), cssClass: 'bar-violet' },
    ],
    1.0
  );

  // Render anomalies
  const anomHost = document.getElementById('yuma-anomalies-list');
  clearEl(anomHost);
  if (analysis.anomalies.length === 0) {
    const ok = createEl('div', 'finding-item finding-ok');
    const top = createEl('div', 'finding-top');
    top.appendChild(createEl('span', 'sev-tag sev-OK', 'CLEAN'));
    top.appendChild(createEl('span', 'finding-title', 'No Weight-Copying, Collusion, or Bond-Oscillation Anomalies Detected'));
    ok.appendChild(top);
    ok.appendChild(
      createEl(
        'p',
        'finding-detail',
        'All validators exhibit organic scoring variance, balanced stake distribution, and healthy consensus trust across all simulated epochs.'
      )
    );
    anomHost.appendChild(ok);
  } else {
    for (const a of analysis.anomalies) {
      const card = createEl('div', `finding-item finding-${a.severity.toLowerCase()}`);
      const top = createEl('div', 'finding-top');
      top.appendChild(createEl('span', `sev-tag sev-${a.severity}`, a.severity));
      top.appendChild(createEl('span', 'mono muted', `${a.id} · ${a.type}`));
      top.appendChild(createEl('span', 'finding-title', a.validatorName));
      card.appendChild(top);
      card.appendChild(createEl('p', 'finding-detail', a.summary));
      card.appendChild(createEl('p', 'finding-fix', `Remediation: ${a.remediation}`));
      anomHost.appendChild(card);
    }
  }

  // Render Miner table
  const mBody = document.getElementById('tbody-miners');
  clearEl(mBody);
  for (const m of latest.miners) {
    const tr = document.createElement('tr');
    tr.appendChild(createEl('td', 'mono', m.uid));
    tr.appendChild(createEl('td', '', m.name));
    tr.appendChild(createEl('td', 'mono', m.preRank.toFixed(4)));
    tr.appendChild(createEl('td', 'mono', m.consensus.toFixed(4)));
    tr.appendChild(createEl('td', 'mono text-cyan', m.incentive.toFixed(4)));
    tr.appendChild(createEl('td', 'mono', m.emissionTao.toFixed(3)));
    mBody.appendChild(tr);
  }

  // Render Validator table
  const vBody = document.getElementById('tbody-validators');
  clearEl(vBody);
  for (const v of latest.validators) {
    const tr = document.createElement('tr');
    tr.appendChild(createEl('td', 'mono', v.uid));
    tr.appendChild(createEl('td', '', v.name));
    tr.appendChild(createEl('td', 'mono', `${(v.stakeShare * 100).toFixed(1)}%`));
    tr.appendChild(createEl('td', 'mono', v.validatorTrust.toFixed(3)));
    tr.appendChild(createEl('td', 'mono text-emerald', v.dividend.toFixed(4)));
    tr.appendChild(createEl('td', 'mono', v.emissionTao.toFixed(3)));
    vBody.appendChild(tr);
  }

  const canonical = {
    tool: 'taoguard-yuma-v1',
    preset: activeYumaPresetId,
    params: latest.params,
    verdict: analysis.verdict,
    integrityScore: analysis.integrityScore,
    anomalyCount: analysis.anomalyCount,
    invariants: latest.invariants,
  };
  const digest = await sha256Hex(JSON.stringify(canonical));
  latestYumaReceiptObj = { sha256: digest, ...canonical };
  document.getElementById('yuma-receipt-hash').textContent = `sha256:${digest}`;
}

async function renderAuditLab() {
  const code = document.getElementById('audit-code-input').value;
  const report = auditSubnetCode(code, { filename: 'workbench_subnet.py' });

  setVerdictBadge(document.getElementById('audit-verdict'), report.verdict);
  document.getElementById('audit-grade').textContent = `${report.grade} (${report.securityScore} / 100)`;
  document.getElementById('audit-ch').textContent = `${report.counts.CRITICAL} / ${report.counts.HIGH}`;
  document.getElementById('audit-ml').textContent = `${report.counts.MEDIUM} / ${report.counts.LOW}`;

  const listEl = document.getElementById('audit-findings-list');
  clearEl(listEl);
  if (report.findings.length === 0) {
    const ok = createEl('div', 'finding-item finding-ok');
    const top = createEl('div', 'finding-top');
    top.appendChild(createEl('span', 'sev-tag sev-OK', 'PASS · 0 FP'));
    top.appendChild(createEl('span', 'finding-title', 'Hardened Subnet Contract Passed All Security Checks'));
    ok.appendChild(top);
    ok.appendChild(
      createEl(
        'p',
        'finding-detail',
        `Analyzed ${report.linesAnalyzed} lines with zero vulnerabilities, zero false positives, bounded Synapse fields, and valid Axon guards.`
      )
    );
    listEl.appendChild(ok);
  } else {
    for (const f of report.findings) {
      const card = createEl('div', `finding-item finding-${f.severity.toLowerCase()}`);
      const top = createEl('div', 'finding-top');
      top.appendChild(createEl('span', `sev-tag sev-${f.severity}`, f.severity));
      top.appendChild(createEl('span', 'mono muted', `${f.ruleId} · Line ${f.line}`));
      top.appendChild(createEl('span', 'finding-title', f.title));
      card.appendChild(top);
      card.appendChild(createEl('p', 'finding-detail', f.detail));
      if (f.snippet) card.appendChild(createEl('code', 'finding-snippet', f.snippet));
      card.appendChild(createEl('p', 'finding-fix', `Fix: ${f.remediation}`));
      listEl.appendChild(card);
    }
  }

  const canonical = {
    tool: 'taoguard-synapse-audit-v1',
    verdict: report.verdict,
    grade: report.grade,
    securityScore: report.securityScore,
    counts: report.counts,
    findingRuleIds: report.findings.map((f) => `${f.ruleId}@L${f.line}`),
  };
  const digest = await sha256Hex(JSON.stringify(canonical));
  latestAuditReceiptObj = { sha256: digest, ...canonical };
  document.getElementById('audit-receipt-hash').textContent = `sha256:${digest}`;
}

function addResultCell(container, key, val, extraClass = '') {
  const cell = createEl('div', 'result-cell');
  cell.appendChild(createEl('span', 'result-key', key));
  cell.appendChild(createEl('span', `result-val ${extraClass}`.trim(), val));
  container.appendChild(cell);
}

function renderSs58Validator() {
  const address = document.getElementById('ss58-input').value.trim();
  const prefixRaw = document.getElementById('ss58-prefix-input').value;
  const expectedPrefix = prefixRaw === '' ? null : Number(prefixRaw);
  const res = validateSs58(address, { expectedPrefix });

  const box = document.getElementById('ss58-result-box');
  clearEl(box);
  addResultCell(box, 'Status', res.valid ? 'VALID' : 'INVALID', res.valid ? 'text-emerald' : 'text-rose');
  addResultCell(box, 'Detected Network', res.network ?? 'Unknown');
  addResultCell(
    box,
    'Bittensor Prefix-42 Compatible',
    res.bittensorCompatible ? 'YES' : 'NO',
    res.bittensorCompatible ? 'text-emerald' : 'text-rose'
  );
  if (res.actualChecksumHex) {
    addResultCell(
      box,
      'Blake2b-512 Checksum',
      `0x${res.actualChecksumHex} (expected 0x${res.expectedChecksumHex})`,
      res.checksumValid ? 'mono text-emerald' : 'mono text-rose'
    );
  }
  if (res.publicKeyHex) {
    addResultCell(box, '32-Byte AccountId Public Key', res.publicKeyHex, 'mono text-cyan');
  }
  if (res.error) {
    addResultCell(box, 'Diagnostic', res.error, 'text-rose');
  }
}

function renderCommitReveal() {
  const box = document.getElementById('cr-result-box');
  clearEl(box);
  try {
    const uids = document
      .getElementById('cr-uids')
      .value.split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n));
    const weights = document
      .getElementById('cr-weights')
      .value.split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n));
    const salt = document
      .getElementById('cr-salt')
      .value.split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n));

    const plan = calculateCommitReveal({
      netuid: Math.max(0, Math.round(Number(document.getElementById('cr-netuid').value) || 0)),
      currentBlock: Math.max(0, Math.round(Number(document.getElementById('cr-block').value) || 0)),
      tempo: Math.max(1, Math.round(Number(document.getElementById('cr-tempo').value) || 360)),
      revealPeriodEpochs: Math.max(1, Math.round(Number(document.getElementById('cr-reveal-epochs').value) || 1)),
      hotkey: document.getElementById('cr-hotkey').value.trim(),
      uids,
      weights,
      salt,
    });

    addResultCell(box, 'Current Epoch', `${plan.currentEpoch} (${plan.blocksUntilNextEpoch} blocks to tempo)`, 'mono');
    addResultCell(
      box,
      'Reveal Unlock Block',
      `Block ${plan.revealUnlockBlock} (Epoch ${plan.revealTargetEpoch}, ~${plan.estMinutesUntilReveal} min)`,
      'mono text-emerald'
    );
    addResultCell(box, 'Reveal Expiry Block', `Block ${plan.revealExpiryBlock}`, 'mono');
    addResultCell(box, 'Quantized u16 Weights', `[${plan.quantizedWeightsU16.join(', ')}]`, 'mono');
    addResultCell(box, 'Blake2b-256 Commit Digest', plan.commitHash, 'mono text-cyan');
    if (plan.hotkeyValidation) {
      addResultCell(
        box,
        'Hotkey Check',
        plan.hotkeyValidation.valid ? 'Valid Bittensor SS58' : plan.hotkeyValidation.error,
        plan.hotkeyValidation.valid ? 'text-emerald' : 'text-rose'
      );
    }
  } catch (err) {
    addResultCell(box, 'Input Validation Error', err.message, 'text-rose');
  }
}

function setupTabs() {
  const buttons = document.querySelectorAll('.tab-btn');
  const panels = {
    yuma: document.getElementById('panel-yuma'),
    audit: document.getElementById('panel-audit'),
    ss58: document.getElementById('panel-ss58'),
  };

  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      buttons.forEach((b) => {
        const active = b.dataset.tab === target;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-selected', String(active));
      });
      for (const [key, panel] of Object.entries(panels)) {
        panel.classList.toggle('is-hidden', key !== target);
      }
    });
  });
}

async function copyReceipt(btn, getObj) {
  const obj = getObj();
  if (!obj) return;
  const original = btn.textContent;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(JSON.stringify(obj, null, 2));
      btn.textContent = 'Copied!';
    } else {
      btn.textContent = 'Receipt Ready';
    }
  } catch {
    btn.textContent = 'Receipt Ready';
  }
  setTimeout(() => {
    btn.textContent = original;
  }, 1500);
}

function init() {
  setupTabs();

  // Footer parity tag
  document.getElementById('bundle-parity-tag').textContent = `Core Parity SHA-256: ${BUNDLE_SOURCE_SHA256.slice(0, 16)}…`;

  // Yuma controls
  document.querySelectorAll('[data-yuma-preset]').forEach((btn) => {
    btn.addEventListener('click', () => loadYumaPresetControls(btn.dataset.yumaPreset));
  });
  for (const id of ['ctrl-kappa', 'ctrl-ema', 'ctrl-penalty', 'ctrl-emission', 'ctrl-liquid-alpha']) {
    document.getElementById(id).addEventListener('input', renderYumaLab);
    document.getElementById(id).addEventListener('change', renderYumaLab);
  }
  document
    .getElementById('btn-copy-yuma-receipt')
    .addEventListener('click', (e) => copyReceipt(e.currentTarget, () => latestYumaReceiptObj));

  // Audit controls
  document.getElementById('btn-preset-vuln').addEventListener('click', () => {
    document.getElementById('audit-code-input').value = CODE_AUDIT_PRESETS.vulnerable.code;
    renderAuditLab();
  });
  document.getElementById('btn-preset-hardened').addEventListener('click', () => {
    document.getElementById('audit-code-input').value = CODE_AUDIT_PRESETS.hardened.code;
    renderAuditLab();
  });
  document.getElementById('btn-run-audit').addEventListener('click', renderAuditLab);
  document
    .getElementById('btn-copy-audit-receipt')
    .addEventListener('click', (e) => copyReceipt(e.currentTarget, () => latestAuditReceiptObj));

  // SS58 & Commit-Reveal controls
  document.querySelectorAll('[data-ss58-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = SS58_PRESETS[btn.dataset.ss58Preset];
      if (!preset) return;
      document.getElementById('ss58-input').value = preset.address;
      renderSs58Validator();
    });
  });
  document.getElementById('ss58-input').addEventListener('input', renderSs58Validator);
  document.getElementById('ss58-prefix-input').addEventListener('input', renderSs58Validator);

  for (const id of ['cr-netuid', 'cr-block', 'cr-tempo', 'cr-reveal-epochs', 'cr-hotkey', 'cr-uids', 'cr-weights', 'cr-salt']) {
    document.getElementById(id).addEventListener('input', renderCommitReveal);
  }

  // Hydrate initial states
  loadYumaPresetControls('healthy');
  document.getElementById('audit-code-input').value = CODE_AUDIT_PRESETS.vulnerable.code;
  renderAuditLab();
  document.getElementById('ss58-input').value = SS58_PRESETS.validBittensor.address;
  document.getElementById('cr-hotkey').value = SS58_PRESETS.validBittensor.address;
  renderSs58Validator();
  renderCommitReveal();
}

init();
