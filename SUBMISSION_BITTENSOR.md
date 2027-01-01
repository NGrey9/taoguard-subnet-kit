# HackQuest Submission Pack — 2026 Bittensor Global Hackathon

> Ready-to-paste submission details for **Track 2: Developer Tools & Infrastructure** ($3,000 USD Track Pool / $17,000 Total Prize Pool, Deadline: Jan 19, 2027 23:59 UTC+8).

---

## 1. Project Overview & Track Selection

- **Project Name:** `TaoGuard Subnet Kit` (`taoguard-subnet-kit`)
- **Selected Track:** **Track 2 — Developer Tools & Infrastructure**
- **One-Line Tagline:** Zero-dependency Bittensor subnet testing, security auditing, Yuma Consensus & weight-copying simulator, loopback Mock Subtensor/Axon CI harness, native `stdio` MCP coding assistant, and offline Strict-CSP Workbench.
- **License:** MIT (Open Source)
- **GitHub Repository:** https://github.com/NGrey9/taoguard-subnet-kit
- **Live Interactive Workbench (GitHub Pages):** https://ngrey9.github.io/taoguard-subnet-kit/
- **Public Demo Video (YouTube):** https://youtu.be/22XZh3ggfKk
- **Originality Disclosure:** 100% net-new codebase created exclusively during the 2026 Bittensor Global Hackathon (no pre-existing project or prior hackathon awards).
- **Testnet NetUID:** N/A — Track 2 Developer Tools & Infrastructure submission (Testnet NetUID applies only to Track 1: Build a Subnet). TaoGuard instead provides an instant zero-cost local loopback Mock Subtensor + Axon CI harness (`127.0.0.1:0`) and live interactive GitHub Pages Workbench.

---

## 2. Concise Project Description (HackQuest Form)

Building and operating a resilient Bittensor subnet requires getting three hard engineering layers right simultaneously: **Yuma Consensus economic parameters**, **Synapse/Axon wire & code security**, and **deterministic CI testing without Testnet flakiness or live TAO burn**.

**TaoGuard Subnet Kit** is a zero-dependency (`"dependencies": {}`), MIT-licensed developer toolkit purpose-built for Bittensor subnet engineers, validator operators, and AI coding agents:

1. **Deterministic BigInt Yuma Consensus & Weight-Copying Simulator (`src/yuma.mjs`)**: Pure-JS fixed-point (`1e9`) implementation of Bittensor's Yuma Consensus clipping (`W_clip`), stake-weighted `kappa`-quantile consensus (`C_j`), EMA & Liquid Alpha bonds, validator trust (`T_v`), miner incentives (`I_j`), validator dividends (`D_i`), and exact dTAO 18/41/41 emission conservation. Paired with a multi-epoch **Weight-Copying & Collusion Anomaly Detector** that catches lag-1 weight copiers (separating true lagged copying from honest static ground-truth convergence via leader drift + cosine lag delta), cartel weight cloning, whale/self-weight dominance, dust-stake spam, and bond oscillation attacks.
2. **Synapse & Axon Security Auditor (`src/synapse-audit.mjs` + `src/py_ast_audit.py`)**: 12 high-precision static rules for Python/TS subnets (hardcoded coldkey mnemonics/hex seeds, `pickle`/`torch.load` RCEs, missing/permissive `blacklist_fn`/`priority_fn`, unbounded Synapse fields causing OOM DoS, disabled signature verification, invalid Blake2b-512 SS58 addresses, missing dendrite timeouts, unvalidated `set_weights`) achieving **0 false positives** on hardened production code, plus an optional zero-pip Python 3 stdlib AST hook and a loopback wire-level Axon HTTP prober (`bt_header_dendrite_nonce` monotonicity, unsigned requests, corrupted SS58 headers, oversized payload caps, 5xx trace leaks).
3. **Zero-Cost Loopback Mock Subtensor + Axon CI Harness (`src/mock-subtensor.mjs`)**: Spins up ephemeral `127.0.0.1:0` Mock Subtensor JSON-RPC and Mock Axon servers with ephemeral `crypto.randomBytes(32)` keys so teams can run deterministic Commit-Reveal epoch lock tests, slow-miner timeout checks, and malformed Synapse fuzzing in GitHub Actions in under 2 seconds.
4. **Native Read-Only `stdio` MCP Server (`src/mcp-server.mjs`)**: Gives Claude Code, Cursor, Codex, and Antigravity agents direct deterministic Bittensor tools (`audit_subnet_code`, `simulate_yuma_epoch`, `detect_weight_copying`, `validate_ss58_hotkey`, `calculate_commit_reveal`) over both `Content-Length` and newline JSON-RPC framing before code ever touches Testnet or Mainnet.
5. **Interactive Offline Strict-CSP Workbench (`docs/index.html`)**: GitHub Pages-ready interactive studio with 4 Yuma attack presets, interactive SVG charts, Vulnerable vs Hardened code audit lab, RFC 7693 Blake2b-512 SS58 validator, Subtensor epoch Commit-Reveal calculator, and Web Crypto SHA-256 verification receipts — running 100% offline with zero external CDNs.

---

## 3. Alignment with Judging Criteria

- **Incentive Mechanism Design (30%):** Directly models Bittensor Yuma Consensus clipping (`W_clip`), Liquid Alpha bond damping, `bonds_penalty`, dTAO 18/41/41 emission conservation invariants, and Commit-Reveal lag-copying / whale collusion / bond-oscillation attack surfaces so subnet founders can stress-test incentive mechanisms *before* spending TAO on subnet registration.
- **Technical Execution (25%):** Zero external runtime dependencies (`"dependencies": {}`), pure-JS RFC 7693 Blake2b-512 verified byte-for-byte against OpenSSL, deterministic BigInt arithmetic, 30 passing automated `node --test` tests (including live `stdio` MCP framing, loopback HTTP wire probes, Python 3 stdlib AST verification, 0-FP hardened fixture, and byte-for-byte `src/` ↔ `docs/` bundle parity), headless Chromium QA (0 console/page/HTTP/CSP errors, 0px overflow at 1440×900 and 390×844), and SHA-pinned CI + GitHub Pages workflows.
- **Market Relevance & Commercial Potential (15%):** Addresses every Track 2 priority listed by Bittensor & Bitstarter: testing frameworks, consensus anomaly monitoring, debugging tools, and Bittensor-specific AI coding assistants (MCP). Directly useful to all 100+ active and incubating Bittensor subnets.
- **Suitability for Bittensor (10%):** Deeply specialized to Bittensor primitives — Yuma Consensus `kappa` clipping, Liquid Alpha, Commit-Reveal `(tempo + 1)` cadence, `bt.Synapse`/`bt.axon`/`bt.dendrite` wire headers (`bt_header_dendrite_nonce`), and Substrate prefix-42 SS58 Blake2b-512 checksums.
- **Scalability & Economic Sustainability (10%):** Zero-cost local CLI/MCP core stays permanently MIT open-source to drive ecosystem adoption; sustainable enterprise layer via hosted multi-subnet continuous weight-copying telemetry, Bitstarter pre-launch security audits, and custom subnet invariant rulepacks.
- **Go-to-Market Strategy (10%):**
  - **Target Customers:** Subnet founders (including Bitstarter cohorts), independent validator teams, and Bittensor developer studios.
  - **Distribution:** Open-source npm/GitHub CLI + GitHub Action security gate + one-click MCP server config for AI IDEs + hosted GitHub Pages Workbench requiring zero install to try.
  - **Roadmap:** Phase 1 (Hackathon): CLI, Yuma/Weight-Copying Lab, Synapse Auditor, Mock Subtensor/Axon Harness, MCP Server, Offline Workbench. Phase 2 (Post-Hackathon): Live read-only Subtensor archive ingestion adapter for historical NetUID weight-copying forensics, CRv3 drand timelock simulator, and GitHub Action PR annotations (SARIF output).

---

## 4. Short Pitch Summary

Every new Bittensor subnet spends weeks debugging consensus parameter tuning, weight-copying attacks, flaky Testnet runs, and preventable Axon security flaws. **TaoGuard Subnet Kit** compresses that entire pre-mainnet validation loop into a single zero-dependency CLI, loopback CI harness, AI coding-agent MCP server, and offline browser Workbench. Subnet founders can simulate Yuma Consensus attacks, prove emission conservation, audit Python Synapse/Axon code with zero false positives, verify SS58 Blake2b-512 hotkeys, and run deterministic Commit-Reveal CI tests in under two seconds — completely free, before risking a single rao of TAO.

---

## 5. Demo Video Script (`2:30` Walkthrough)

| Timestamp | Visual / Screen Action | Narration |
|---|---|---|
| **0:00 – 0:20** | Open GitHub Pages Workbench (`docs/index.html`) showing the clean dark UI & Strict-CSP / Zero-Dependencies badges. | "Hi judges! Launching a secure Bittensor subnet today means fighting weight-copying cartels, Axon DoS and RCE bugs, and slow, flaky Testnet testing. Meet **TaoGuard Subnet Kit** — a zero-dependency testing, security, Yuma Consensus, and MCP DevKit for Bittensor subnet engineers." |
| **0:20 – 0:55** | In **Tab 1 (Yuma Consensus & Weight-Copying Lab)**, start on *Healthy Balanced Subnet* (`HEALTHY`, 100/100, 0 anomalies, Conservation PASS). Click *Weight-Copying Cartel* -> instant `CRITICAL` verdict, SVG bar charts update, lag-1 copier + cartel clone + dust spam alerts appear. Click *Single-Whale Collusion* and drag `kappa` / `bondsPenalty` sliders to show clipping and dividend shifts, then highlight the deterministic `sha256:` receipt. | "First, our BigInt fixed-point Yuma Consensus lab lets founders model exact `W_clip` clipping, Liquid Alpha bonds, and dTAO 18/41/41 emissions locally. Switching from a healthy subnet to a Weight-Copying Cartel instantly catches lag-1 copiers, cloned cartel vectors, and dust spam — and generates a reproducible Web Crypto SHA-256 verification receipt, 100% offline under strict CSP." |
| **0:55 – 1:25** | Switch to **Tab 2 (Synapse & Subnet Code Auditor)**. Show *Vulnerable Subnet* flagging hardcoded mnemonic (`BT-SEC-001`), `pickle`/`torch.load` RCE (`BT-SEC-002`), missing `blacklist_fn`/`priority_fn`, unbounded Synapse fields, and corrupted SS58 checksum. Click **Load Hardened Subnet (0 FP)** -> instant `PASS`, Grade `A+ (100/100)`, 0 findings. | "Next, our Synapse and Axon auditor catches the real failure modes that burn subnet teams — hardcoded coldkey mnemonics, unsafe `pickle` or `torch.load`, missing blacklist/priority guards, unbounded OOM Synapse fields, and corrupted SS58 hotkeys — while scoring zero false positives on hardened production code." |
| **1:25 – 1:45** | Switch to **Tab 3 (SS58 & Commit-Reveal)**. Click *Substrate Alice (42)* (valid Blake2b-512 checksum + 32-byte pubkey) then *Corrupted Checksum* (`INVALID`). Show the live Subtensor `(tempo + 1)` Commit-Reveal window & Blake2b-256 digest updating as `revealPeriodEpochs` changes. | "Built-in pure-JS RFC 7693 Blake2b-512 verifies SS58 hotkeys offline and calculates exact Subtensor epoch tempo unlock blocks and Commit-Reveal digests." |
| **1:45 – 2:15** | Switch to terminal. Run `npm test` (30/30 tests pass in ~1.8s) and `node bin/taoguard.mjs mock-test` (loopback Mock Subtensor + Axon harness showing timeout trigger, premature reveal block, and hardened vs vulnerable Axon wire probes). Show MCP JSON config snippet for Claude Code / Cursor. | "In CI, our loopback Mock Subtensor and Axon harness spins up ephemeral `127.0.0.1` nodes with zero live TAO, testing Commit-Reveal locks, miner timeouts, and wire-level nonce replay protection in under two seconds. And our native `stdio` MCP server lets Claude Code, Cursor, or Antigravity run all five TaoGuard tools automatically while writing subnet code." |
| **2:15 – 2:30** | Return to README / repository overview showing MIT License, `"dependencies": {}`, and SHA-pinned GitHub Actions CI + Pages workflows. | "Zero external dependencies, 30 automated tests, headless browser QA verified, MIT licensed, and ready for every Bittensor builder today. Thank you!" |
