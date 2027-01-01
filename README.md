# TaoGuard Subnet Kit (`taoguard-subnet-kit`)

[![CI](https://github.com/NGrey9/taoguard-subnet-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/NGrey9/taoguard-subnet-kit/actions/workflows/ci.yml)

> **Zero-Dependency Bittensor Subnet Testing, Security, Yuma Consensus & Weight-Integrity DevKit**
>
> Deterministic BigInt Yuma Consensus Simulator · Weight-Copying & Collusion Detector · Synapse/Axon Static & Wire Auditor · Zero-Cost Loopback Mock Subtensor/Axon CI Harness · Native Read-Only `stdio` MCP Server · Offline Strict-CSP Workbench

Built for the **2026 Bittensor Global Hackathon (Track 2: Developer Tools & Infrastructure)** — 100% net-new open-source MIT code with `"dependencies": {}` (Node.js 22+/24 ESM + optional Python 3 standard-library AST hook).

- **Live Interactive Workbench (GitHub Pages):** https://ngrey9.github.io/taoguard-subnet-kit/
- **Demo Video (YouTube):** https://youtu.be/22XZh3ggfKk
- **Source Repository:** https://github.com/NGrey9/taoguard-subnet-kit

---

## Why TaoGuard?

Shipping a Bittensor subnet to Testnet or Mainnet without local consensus, weight-integrity, and Axon security verification is expensive and slow:

- **Incentive gaming & weight-copying** erode emissions silently across epochs when Commit-Reveal, `kappa`, Liquid Alpha, or `bonds_penalty` are misconfigured.
- **Axon & Synapse security bugs** — hardcoded coldkey mnemonics, `pickle`/`torch.load(..., weights_only=False)` RCEs, missing `blacklist_fn`/`priority_fn`, unbounded tensor/list fields (OOM DoS), replayed `bt_header_dendrite_nonce`, and corrupted SS58 hotkeys — routinely break miners and validators in production.
- **Live Testnet CI tests** are flaky, rate-limited, and require funded test wallets.

**TaoGuard Subnet Kit** eliminates all three bottlenecks locally in milliseconds with **zero external npm packages**, **zero live TAO**, and **zero network calls**.

---

## Core Architecture

| Module | File | Capabilities |
|---|---|---|
| **Yuma Consensus & Weight-Integrity Engine** | `src/yuma.mjs` | Deterministic BigInt fixed-point (`1e9`) Yuma Consensus clipping (`W_clip`, stake-weighted `kappa`-quantile consensus `C_j`, EMA & Liquid Alpha bonds, validator trust `T_v`, miner incentives `I_j`, validator dividends `D_i`, dTAO 18/41/41 emission conservation) + Multi-Epoch Anomaly Detector (`WEIGHT_COPYING_LAG`, `CARTEL_CLONE_WEIGHTS`, `WHALE_COLLUSION_DOMINANCE`, `DUST_STAKE_SPAM`, `BOND_OSCILLATION`). |
| **Synapse & Axon Security Auditor** | `src/synapse-audit.mjs` + `src/py_ast_audit.py` | 12 static Python/TS security rules (`BT-SEC-001`..`BT-SEC-012`) with **0 false positives** on hardened subnets + optional zero-pip Python 3 stdlib AST hook + loopback-only (`127.0.0.1`) wire-level Axon HTTP probe (`BT-WIRE-001`..`005` for unsigned requests, nonce replay, corrupted SS58 headers, OOM payload caps, 5xx trace leaks). |
| **Pure-JS Blake2b-512, SS58 & Commit-Reveal** | `src/crypto-ss58.mjs` | RFC 7693 Blake2b-512/256 verified against OpenSSL, Base58 codec, Substrate/Bittensor prefix-42 & extended SS58 validation, and Subtensor `(tempo + 1)` epoch cadence + deterministic Blake2b-256 CRv2 commitment calculator. |
| **Zero-Cost Loopback Mock Subtensor + Axon** | `src/mock-subtensor.mjs` | Ephemeral `127.0.0.1:0` HTTP JSON-RPC Mock Subtensor + hardened/vulnerable Mock Axon servers using ephemeral `crypto.randomBytes(32)` keys, Commit-Reveal epoch lock enforcement, slow-miner timeout testing, and fuzzing. |
| **Read-Only `stdio` MCP Server** | `src/mcp-server.mjs` | Native MCP server supporting both `Content-Length` and newline-delimited JSON-RPC 2.0 framing, exposing 5 Bittensor tools to Claude Code, Cursor, Codex, and Antigravity agents. |
| **Offline Strict-CSP Interactive Workbench** | `docs/index.html` | GitHub Pages-ready interactive lab with zero CDNs, strict CSP (`connect-src 'none'`), inline SVG favicon, interactive SVG charts, Web Crypto SHA-256 receipts, and 0px mobile/desktop overflow. |

---

## Quick Start

Requires **Node.js >= 22** (tested on Node 22 & 24) and optional **Python 3** (stdlib only) for `--python-ast`.

```bash
# 1. Run full automated test suite (30 tests, 0 external deps)
npm test

# 2. Run full interactive CLI showcase (4 Yuma presets + Synapse audits + Loopback Harness)
npm run demo

# 3. Verify browser Workbench bundle matches src/ byte-for-byte
npm run verify:docs
```

### CLI Examples

```bash
# Audit vulnerable vs hardened Bittensor subnet files
node bin/taoguard.mjs audit fixtures/vulnerable_subnet.py --python-ast
node bin/taoguard.mjs audit fixtures/hardened_subnet.py --python-ast --strict

# Simulate Yuma Consensus & Weight-Copying Detection across built-in presets
node bin/taoguard.mjs yuma --preset healthy
node bin/taoguard.mjs yuma --preset weight_copying_cartel
node bin/taoguard.mjs yuma --preset single_whale_collusion
node bin/taoguard.mjs yuma --preset bond_oscillation_attack
node bin/taoguard.mjs yuma --file fixtures/sample_epochs.json --json

# Validate Bittensor SS58 hotkeys (RFC 7693 Blake2b-512 checksum)
node bin/taoguard.mjs ss58 5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY --prefix 42

# Calculate Subtensor epoch tempo & Commit-Reveal v2 hash
node bin/taoguard.mjs commit-reveal --netuid 1 --block 4500120 --tempo 360 --reveal-epochs 2

# Run zero-cost deterministic loopback Mock Subtensor + Axon integration CI harness
node bin/taoguard.mjs mock-test
```

---

## Native `stdio` MCP Server (AI Coding Assistant)

Configure TaoGuard as a local, read-only Bittensor MCP server in Claude Code, Cursor, Codex, or Antigravity:

```json
{
  "mcpServers": {
    "taoguard-subnet-kit": {
      "command": "node",
      "args": ["bin/taoguard.mjs", "mcp"]
    }
  }
}
```

Exposed deterministic MCP tools:
1. `audit_subnet_code` — Static Synapse, Axon, and Validator security & contract audit.
2. `simulate_yuma_epoch` — BigInt Yuma Consensus simulation with dTAO emission conservation invariants.
3. `detect_weight_copying` — Multi-epoch lag-1 weight copying, cartel cloning, whale collusion, dust spam, and bond oscillation detector.
4. `validate_ss58_hotkey` — RFC 7693 Blake2b-512 SS58 validation and 32-byte public key encoding.
5. `calculate_commit_reveal` — Subtensor tempo window and Blake2b-256 commit digest calculator.

---

## Offline Strict-CSP Workbench (`docs/`)

Open `docs/index.html` via any local static server (or deploy directly to GitHub Pages via `.github/workflows/pages.yml`):

```bash
npx --no-install http-server docs 2>/dev/null || python3 -m http.server 8080 --directory docs
```

Features:
- **Yuma Consensus & Weight-Copying Lab** — 4 realistic presets, live `kappa` / EMA / `bondsPenalty` / `Liquid Alpha` / emission sliders, interactive SVG charts, anomaly diagnostics, and deterministic Web Crypto SHA-256 receipts.
- **Synapse & Subnet Code Auditor** — One-click Vulnerable vs Hardened (0-FP) presets + custom code editor.
- **SS58 & Commit-Reveal Calculator** — Live Blake2b-512 checksum verification and Subtensor epoch reveal window planner.
- **Zero external requests** — Enforced by `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">`.

---

## Security, Determinism & Disclosure

- **Zero runtime dependencies**: `"dependencies": {}` verified in CI.
- **Loopback-only active testing**: `auditAxonEndpoint` strictly refuses any non-loopback target (`127.0.0.1` / `localhost` only), and `MockSubtensor`/`MockAxon` bind only to `127.0.0.1:0` with ephemeral `crypto.randomBytes(32)` keys.
- **Commit-Reveal note**: Commit hash calculation mirrors Bittensor Subtensor CRv2 Blake2b-256 structure; mainnet CRv3 additionally applies drand timelock encryption over the target reveal epoch.
- **Hackathon disclosure**: All code, tests, fixtures, MCP server, and Workbench assets in this repository were written 100% net-new for the 2026 Bittensor Global Hackathon.

## License

MIT — see [LICENSE](./LICENSE).
