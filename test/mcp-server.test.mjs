import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { CODE_AUDIT_PRESETS, SS58_PRESETS } from '../src/presets.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'taoguard.mjs');

function frameContentLength(obj) {
  const json = JSON.stringify(obj);
  return `Content-Length: ${Buffer.byteLength(json, 'utf8')}\r\n\r\n${json}`;
}

function parseContentLengthFrames(buf) {
  const messages = [];
  let offset = 0;
  while (offset < buf.length) {
    const sep = buf.indexOf('\r\n\r\n', offset);
    if (sep === -1) break;
    const header = buf.subarray(offset, sep).toString('ascii');
    const m = header.match(/Content-Length:\s*(\d+)/i);
    if (!m) break;
    const len = parseInt(m[1], 10);
    const bodyStart = sep + 4;
    if (buf.length < bodyStart + len) break;
    messages.push(JSON.parse(buf.subarray(bodyStart, bodyStart + len).toString('utf8')));
    offset = bodyStart + len;
  }
  return messages;
}

function runMcpSession(rawInput) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, 'mcp'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const outChunks = [];
    const errChunks = [];
    child.stdout.on('data', (c) => outChunks.push(c));
    child.stderr.on('data', (c) => errChunks.push(c));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        code,
        stdout: Buffer.concat(outChunks),
        stderr: Buffer.concat(errChunks).toString('utf8'),
      });
    });
    child.stdin.end(rawInput);
  });
}

test('Live stdio MCP server handles Content-Length JSON-RPC framing across initialize, tools/list, and tools/call', async () => {
  const reqs = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'audit_subnet_code', arguments: { code: CODE_AUDIT_PRESETS.hardened.code, filename: 'clean.py' } },
    },
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'detect_weight_copying', arguments: { preset: 'weight_copying_cartel' } },
    },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'validate_ss58_hotkey', arguments: { address: SS58_PRESETS.substrateAlice.address, expectedPrefix: 42 } },
    },
  ];

  const { code, stdout, stderr } = await runMcpSession(reqs.map(frameContentLength).join(''));
  assert.equal(code, 0, stderr);
  const responses = parseContentLengthFrames(stdout);
  assert.equal(responses.length, 5); // notification yields no response

  assert.equal(responses[0].result.serverInfo.name, 'taoguard-subnet-kit');
  assert.ok(responses[1].result.tools.length >= 5);
  assert.equal(responses[2].result.structuredContent.findingCount, 0);
  assert.equal(responses[3].result.structuredContent.verdict, 'CRITICAL');
  assert.equal(responses[4].result.structuredContent.valid, true);
});

test('Live stdio MCP server handles newline-delimited JSON-RPC framing and unknown method error cleanly', async () => {
  const lines = [
    JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'ping' }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'simulate_yuma_epoch', arguments: { preset: 'healthy' } },
    }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: { name: 'calculate_commit_reveal', arguments: { netuid: 1, currentBlock: 4500120, tempo: 360 } },
    }),
    JSON.stringify({ jsonrpc: '2.0', id: 13, method: 'nonexistent/method' }),
  ].join('\n') + '\n';

  const { code, stdout, stderr } = await runMcpSession(lines);
  assert.equal(code, 0, stderr);
  const responses = stdout
    .toString('utf8')
    .trim()
    .split('\n')
    .map((ln) => JSON.parse(ln));

  assert.equal(responses.length, 4);
  assert.deepEqual(responses[0].result, {});
  assert.equal(responses[1].result.structuredContent.invariants.conservationPassed, true);
  assert.ok(responses[2].result.structuredContent.commitHash.startsWith('0x'));
  assert.equal(responses[3].error.code, -32601);
});

test('Live stdio MCP server reports JSON-RPC parse error (-32700) and unknown tool isError cleanly', async () => {
  const lines = [
    '{broken-json',
    JSON.stringify({
      jsonrpc: '2.0',
      id: 20,
      method: 'tools/call',
      params: { name: 'does_not_exist', arguments: {} },
    }),
  ].join('\n') + '\n';

  const { code, stdout, stderr } = await runMcpSession(lines);
  assert.equal(code, 0, stderr);
  const responses = stdout
    .toString('utf8')
    .trim()
    .split('\n')
    .map((ln) => JSON.parse(ln));

  assert.equal(responses.length, 2);
  assert.equal(responses[0].error.code, -32700);
  assert.equal(responses[1].result.isError, true);
});

