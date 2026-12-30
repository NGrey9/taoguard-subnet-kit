/**
 * Native Read-Only `stdio` MCP Server for Bittensor Subnet Developers.
 *
 * Zero external dependencies. Supports BOTH standard LSP Content-Length framing
 * and newline-delimited JSON-RPC 2.0 framing for seamless integration with
 * Claude Code, Cursor, Codex, and Antigravity agents.
 */

import { auditSubnetCode } from './synapse-audit.mjs';
import { simulateYumaEpoch, detectWeightCopying } from './yuma.mjs';
import { validateSs58, encodeSs58, calculateCommitReveal } from './crypto-ss58.mjs';
import { YUMA_PRESETS } from './presets.mjs';

export const MCP_SERVER_INFO = {
  name: 'taoguard-subnet-kit',
  version: '1.0.0',
};

export const MCP_TOOLS = [
  {
    name: 'audit_subnet_code',
    description:
      'Statically audit Bittensor Python/TypeScript Synapse, Axon, and Validator source code for security flaws (hardcoded mnemonics/seeds, unsafe pickle/torch.load, missing blacklist_fn/priority_fn, unbounded Synapse OOM fields, corrupted SS58 hotkeys, missing dendrite timeouts, unvalidated set_weights).',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', description: 'Source code of the Bittensor subnet file to audit.' },
        filename: { type: 'string', description: 'Optional filename for report context (default: subnet.py).' },
      },
      required: ['code'],
    },
  },
  {
    name: 'simulate_yuma_epoch',
    description:
      'Run deterministic BigInt-safe Bittensor Yuma Consensus simulation (W_clip, stake-weighted median consensus C_j, EMA/Liquid-Alpha bonds, validator trust, miner incentives, validator dividends, and dTAO 18/41/41 emission conservation). Accepts either a built-in preset name or explicit validators, miners, and weights.',
    inputSchema: {
      type: 'object',
      properties: {
        preset: {
          type: 'string',
          enum: ['healthy', 'weight_copying_cartel', 'single_whale_collusion', 'bond_oscillation_attack'],
          description: 'Optional built-in subnet scenario preset.',
        },
        validators: { type: 'array', description: 'Validator list [{uid, name, stake}].' },
        miners: { type: 'array', description: 'Miner list [{uid, name}].' },
        weights: { type: 'array', description: '2D weight matrix [validatorIdx][minerIdx].' },
        params: { type: 'object', description: 'Optional Yuma params {kappa, bondsMovingAvg, bondsPenalty, liquidAlpha, emissionTao}.' },
      },
    },
  },
  {
    name: 'detect_weight_copying',
    description:
      'Analyze multi-epoch Bittensor validator weight history to detect lag-1 weight copying, cartel weight cloning, whale/self-weight collusion dominance, dust-stake Sybil spam, and sudden bond oscillation attacks.',
    inputSchema: {
      type: 'object',
      properties: {
        preset: {
          type: 'string',
          enum: ['healthy', 'weight_copying_cartel', 'single_whale_collusion', 'bond_oscillation_attack'],
          description: 'Optional built-in multi-epoch preset to analyze.',
        },
        epochs: {
          type: 'array',
          description: 'Array of epoch snapshots [{epoch, validators, miners, weights}].',
        },
        options: { type: 'object', description: 'Optional detector threshold overrides.' },
      },
    },
  },
  {
    name: 'validate_ss58_hotkey',
    description:
      'Validate a Bittensor/Substrate SS58 hotkey or coldkey address using RFC 7693 Blake2b-512 checksum verification, or encode a 32-byte public key hex string into SS58.',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'SS58 address to validate.' },
        expectedPrefix: { type: 'integer', description: 'Optional expected SS58 network prefix (42 for Bittensor).' },
        encodePublicKeyHex: { type: 'string', description: 'Optional 32-byte hex public key to encode into SS58.' },
        prefix: { type: 'integer', description: 'Network prefix when encoding (default: 42).' },
      },
    },
  },
  {
    name: 'calculate_commit_reveal',
    description:
      'Calculate Bittensor Subtensor epoch tempo boundaries, commit-reveal unlock block, ETA, and deterministic Blake2b-256 weight commit hash.',
    inputSchema: {
      type: 'object',
      properties: {
        netuid: { type: 'integer' },
        currentBlock: { type: 'integer' },
        tempo: { type: 'integer' },
        revealPeriodEpochs: { type: 'integer' },
        hotkey: { type: 'string' },
        uids: { type: 'array', items: { type: 'integer' } },
        weights: { type: 'array', items: { type: 'number' } },
        salt: { type: 'array', items: { type: 'integer' } },
        versionKey: { type: 'integer' },
      },
    },
  },
];

export function executeMcpTool(name, args = {}) {
  switch (name) {
    case 'audit_subnet_code': {
      if (typeof args.code !== 'string') {
        throw new Error('audit_subnet_code requires a string "code" argument');
      }
      return auditSubnetCode(args.code, { filename: args.filename ?? 'subnet.py' });
    }
    case 'simulate_yuma_epoch': {
      if (args.preset) {
        const preset = YUMA_PRESETS[args.preset];
        if (!preset) throw new Error(`Unknown preset: ${args.preset}`);
        const ep = preset.epochs[preset.epochs.length - 1];
        return simulateYumaEpoch({
          validators: ep.validators,
          miners: ep.miners,
          weights: ep.weights,
          params: { ...preset.params, ...(args.params ?? {}) },
        });
      }
      return simulateYumaEpoch(args);
    }
    case 'detect_weight_copying': {
      if (args.preset) {
        const preset = YUMA_PRESETS[args.preset];
        if (!preset) throw new Error(`Unknown preset: ${args.preset}`);
        return detectWeightCopying(preset.epochs, { yumaParams: preset.params, ...(args.options ?? {}) });
      }
      return detectWeightCopying(args.epochs, args.options ?? {});
    }
    case 'validate_ss58_hotkey': {
      if (args.encodePublicKeyHex) {
        const prefix = args.prefix ?? 42;
        const encoded = encodeSs58(args.encodePublicKeyHex, prefix);
        return validateSs58(encoded, { expectedPrefix: prefix });
      }
      if (typeof args.address !== 'string') {
        throw new Error('validate_ss58_hotkey requires "address" or "encodePublicKeyHex"');
      }
      return validateSs58(args.address, { expectedPrefix: args.expectedPrefix ?? null });
    }
    case 'calculate_commit_reveal': {
      return calculateCommitReveal(args);
    }
    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}

export function handleJsonRpcMessage(msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  // Notifications have no id and expect no response
  const isNotification = msg.id === undefined;

  switch (msg.method) {
    case 'initialize': {
      const protocolVersion = msg.params?.protocolVersion ?? '2024-11-05';
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion,
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }
    case 'notifications/initialized':
    case 'initialized':
      return null;
    case 'ping':
      return isNotification ? null : { jsonrpc: '2.0', id: msg.id, result: {} };
    case 'tools/list':
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: { tools: MCP_TOOLS },
      };
    case 'tools/call': {
      const toolName = msg.params?.name;
      const toolArgs = msg.params?.arguments ?? {};
      try {
        const output = executeMcpTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
            structuredContent: output,
            isError: false,
          },
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            content: [{ type: 'text', text: `Error: ${err.message}` }],
            isError: true,
          },
        };
      }
    }
    default:
      if (isNotification) return null;
      return {
        jsonrpc: '2.0',
        id: msg.id,
        error: { code: -32601, message: `Method not found: ${msg.method}` },
      };
  }
}

function writeFramedMessage(outputStream, payloadObj, mode) {
  const json = JSON.stringify(payloadObj);
  if (mode === 'content-length') {
    const byteLen = Buffer.byteLength(json, 'utf8');
    outputStream.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    outputStream.write(`${json}\n`);
  }
}

/**
 * Start the read-only stdio MCP server loop on provided streams (defaults to process.stdin/stdout).
 * Automatically detects Content-Length or newline-delimited JSON-RPC per message.
 */
export function startStdioMcpServer(inputStream = process.stdin, outputStream = process.stdout) {
  let buffer = Buffer.alloc(0);

  function processBuffer() {
    while (buffer.length > 0) {
      // Skip leading whitespace/newlines when searching for next frame
      let start = 0;
      while (start < buffer.length && (buffer[start] === 0x20 || buffer[start] === 0x09 || buffer[start] === 0x0d || buffer[start] === 0x0a)) {
        start++;
      }
      if (start > 0) buffer = buffer.subarray(start);
      if (buffer.length === 0) break;

      const headPreview = buffer.subarray(0, Math.min(32, buffer.length)).toString('ascii');

      if (/^content-length:/i.test(headPreview)) {
        // Content-Length LSP/MCP framing
        let sepIdx = buffer.indexOf('\r\n\r\n');
        let sepLen = 4;
        if (sepIdx === -1) {
          sepIdx = buffer.indexOf('\n\n');
          sepLen = 2;
        }
        if (sepIdx === -1) break; // Wait for complete headers

        const headerText = buffer.subarray(0, sepIdx).toString('ascii');
        const lenMatch = headerText.match(/content-length:\s*(\d+)/i);
        if (!lenMatch) {
          buffer = buffer.subarray(sepIdx + sepLen);
          continue;
        }
        const contentLen = parseInt(lenMatch[1], 10);
        const bodyStart = sepIdx + sepLen;
        if (buffer.length < bodyStart + contentLen) break; // Wait for full payload

        const rawJson = buffer.subarray(bodyStart, bodyStart + contentLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + contentLen);

        try {
          const parsed = JSON.parse(rawJson);
          const response = handleJsonRpcMessage(parsed);
          if (response) writeFramedMessage(outputStream, response, 'content-length');
        } catch (err) {
          writeFramedMessage(
            outputStream,
            { jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } },
            'content-length'
          );
        }
      } else {
        // Newline-delimited JSON-RPC framing
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx === -1) break; // Wait for newline
        const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (!line) continue;

        try {
          const parsed = JSON.parse(line);
          const response = handleJsonRpcMessage(parsed);
          if (response) writeFramedMessage(outputStream, response, 'newline');
        } catch (err) {
          writeFramedMessage(
            outputStream,
            { jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } },
            'newline'
          );
        }
      }
    }
  }

  const onData = (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
    processBuffer();
  };

  inputStream.on('data', onData);
  return {
    stop() {
      inputStream.off('data', onData);
    },
  };
}
