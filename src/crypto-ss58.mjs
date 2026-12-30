/**
 * Pure-JS RFC 7693 Blake2b, Base58, Substrate/Bittensor SS58 codec,
 * and Bittensor Epoch Tempo + Commit-Reveal v2 deterministic hash utilities.
 *
 * Zero external dependencies — identical behavior in Node.js 22+ and modern browsers.
 */

const MASK64 = 0xffffffffffffffffn;

const BLAKE2B_IV = new BigUint64Array([
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
]);

const BLAKE2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

function blake2bG(v, a, b, c, d, x, y) {
  v[a] = (v[a] + v[b] + x) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 32n);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 24n);
  v[a] = (v[a] + v[b] + y) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 16n);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 63n);
}

function blake2bCompress(h, block, t, isLast) {
  const v = new BigUint64Array(16);
  const m = new BigUint64Array(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2B_IV[i];
  }
  v[12] ^= t & MASK64;
  v[13] ^= (t >> 64n) & MASK64;
  if (isLast) {
    v[14] = (~v[14]) & MASK64;
  }

  const view = new DataView(block.buffer, block.byteOffset, 128);
  for (let i = 0; i < 16; i++) {
    m[i] = view.getBigUint64(i * 8, true);
  }

  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r];
    blake2bG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    blake2bG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    blake2bG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    blake2bG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    blake2bG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    blake2bG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    blake2bG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    blake2bG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }

  for (let i = 0; i < 8; i++) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

/**
 * Pure-JS RFC 7693 Blake2b hash.
 * @param {Uint8Array | string} input
 * @param {number} [outLen=64] Output length in bytes (1..64).
 * @returns {Uint8Array}
 */
export function blake2b(input, outLen = 64) {
  if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) {
    throw new RangeError('outLen must be an integer between 1 and 64');
  }
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  const h = new BigUint64Array(BLAKE2B_IV);
  h[0] ^= 0x01010000n ^ BigInt(outLen);

  let offset = 0;
  let bytesCompressed = 0n;
  const block = new Uint8Array(128);

  if (data.length === 0) {
    blake2bCompress(h, block, 0n, true);
  } else {
    while (offset + 128 < data.length) {
      block.set(data.subarray(offset, offset + 128));
      bytesCompressed += 128n;
      blake2bCompress(h, block, bytesCompressed, false);
      offset += 128;
    }
    block.fill(0);
    const remaining = data.length - offset;
    block.set(data.subarray(offset));
    bytesCompressed += BigInt(remaining);
    blake2bCompress(h, block, bytesCompressed, true);
  }

  const out = new Uint8Array(64);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setBigUint64(i * 8, h[i], true);
  }
  return out.subarray(0, outLen);
}

export function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex) {
  const clean = String(hex).trim().replace(/^0x/i, '');
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

export function base58Encode(bytes) {
  const input = new Uint8Array(bytes);
  let zeros = 0;
  while (zeros < input.length && input[zeros] === 0) zeros++;

  const digits = [0];
  for (let i = zeros; i < input.length; i++) {
    let carry = input[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) {
    out += BASE58_ALPHABET[digits[i]];
  }
  return out;
}

export function base58Decode(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new Error('Base58 input must be a non-empty string');
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros++;

  const bytes = [0];
  for (let i = zeros; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128 || BASE58_MAP[code] === -1) {
      throw new Error(`Invalid Base58 character "${str[i]}" at position ${i}`);
    }
    let carry = BASE58_MAP[code];
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  // Strip accidental trailing zero if input was all '1's
  const hasNonZero = zeros < str.length;
  const payload = hasNonZero ? bytes.reverse() : [];
  const out = new Uint8Array(zeros + payload.length);
  out.set(payload, zeros);
  return out;
}

const SS58_PREFIX_BYTES = new TextEncoder().encode('SS58PRE');

function encodeSs58Prefix(prefix) {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 16383) {
    throw new RangeError('SS58 prefix must be an integer between 0 and 16383');
  }
  if (prefix < 64) {
    return new Uint8Array([prefix]);
  }
  const first = ((prefix & 0x00fc) >> 2) | 0x40;
  const second = (prefix >> 8) | ((prefix & 0x0003) << 6);
  return new Uint8Array([first, second]);
}

function decodeSs58Prefix(raw) {
  if (raw.length < 3) {
    throw new Error('SS58 payload too short');
  }
  const first = raw[0];
  if (first < 64) {
    return { prefix: first, prefixLen: 1 };
  }
  if (first < 128) {
    const second = raw[1];
    const prefix = (((first & 0x3f) << 2) | (second >> 6)) | ((second & 0x3f) << 8);
    return { prefix, prefixLen: 2 };
  }
  throw new Error('Reserved SS58 prefix byte (>= 128)');
}

function computeSs58Checksum(prefixAndPubkey, checksumLen) {
  const buf = new Uint8Array(SS58_PREFIX_BYTES.length + prefixAndPubkey.length);
  buf.set(SS58_PREFIX_BYTES, 0);
  buf.set(prefixAndPubkey, SS58_PREFIX_BYTES.length);
  return blake2b(buf, 64).subarray(0, checksumLen);
}

/**
 * Encode a 32-byte public key (Uint8Array or hex string) into Substrate/Bittensor SS58 format.
 * Default prefix 42 is Bittensor / Substrate generic format.
 */
export function encodeSs58(publicKey, prefix = 42) {
  const pubBytes = typeof publicKey === 'string' ? hexToBytes(publicKey) : new Uint8Array(publicKey);
  if (pubBytes.length !== 32) {
    throw new Error(`Expected 32-byte public key, got ${pubBytes.length} bytes`);
  }
  const prefixBytes = encodeSs58Prefix(prefix);
  const body = new Uint8Array(prefixBytes.length + pubBytes.length);
  body.set(prefixBytes, 0);
  body.set(pubBytes, prefixBytes.length);
  const checksum = computeSs58Checksum(body, 2);

  const full = new Uint8Array(body.length + 2);
  full.set(body, 0);
  full.set(checksum, body.length);
  return base58Encode(full);
}

/**
 * Validate and decode a Substrate/Bittensor SS58 address.
 * Verifies Base58 encoding, prefix decoding, 32-byte key length, and Blake2b-512 checksum.
 */
export function validateSs58(address, options = {}) {
  const expectedPrefix = options.expectedPrefix ?? null;
  if (typeof address !== 'string' || address.trim().length === 0) {
    return {
      valid: false,
      address: String(address ?? ''),
      error: 'SS58 address must be a non-empty string',
    };
  }
  const trimmed = address.trim();
  let raw;
  try {
    raw = base58Decode(trimmed);
  } catch (err) {
    return {
      valid: false,
      address: trimmed,
      error: err.message,
    };
  }

  let prefixInfo;
  try {
    prefixInfo = decodeSs58Prefix(raw);
  } catch (err) {
    return {
      valid: false,
      address: trimmed,
      error: err.message,
    };
  }

  const { prefix, prefixLen } = prefixInfo;
  const payloadLen = raw.length - prefixLen;
  // Standard Bittensor / Substrate Sr25519/Ed25519 AccountId32 has 32 pubkey + 2 checksum = 34 bytes
  const checksumLen = payloadLen === 34 || payloadLen === 35 ? 2 : 1;
  const keyLen = payloadLen - checksumLen;

  if (keyLen !== 32) {
    return {
      valid: false,
      address: trimmed,
      prefix,
      keyLengthBytes: keyLen,
      error: `Invalid SS58 account key length: expected 32 bytes for Bittensor AccountId32, got ${keyLen} bytes`,
    };
  }

  const body = raw.subarray(0, prefixLen + keyLen);
  const pubkey = raw.subarray(prefixLen, prefixLen + keyLen);
  const actualChecksum = raw.subarray(prefixLen + keyLen);
  const expectedChecksum = computeSs58Checksum(body, checksumLen);

  let checksumMatch = actualChecksum.length === expectedChecksum.length;
  for (let i = 0; checksumMatch && i < actualChecksum.length; i++) {
    if (actualChecksum[i] !== expectedChecksum[i]) checksumMatch = false;
  }

  const networkName =
    prefix === 42
      ? 'Bittensor / Substrate Generic (42)'
      : prefix === 0
        ? 'Polkadot (0)'
        : prefix === 2
          ? 'Kusama (2)'
          : `Substrate Prefix ${prefix}`;

  const prefixMismatch = expectedPrefix !== null && prefix !== expectedPrefix;

  return {
    valid: checksumMatch && !prefixMismatch,
    checksumValid: checksumMatch,
    prefixValid: !prefixMismatch,
    address: trimmed,
    prefix,
    network: networkName,
    bittensorCompatible: prefix === 42 && checksumMatch,
    publicKeyHex: '0x' + bytesToHex(pubkey),
    actualChecksumHex: bytesToHex(actualChecksum),
    expectedChecksumHex: bytesToHex(expectedChecksum),
    error: !checksumMatch
      ? `Blake2b-512 SS58 checksum mismatch (got 0x${bytesToHex(actualChecksum)}, expected 0x${bytesToHex(expectedChecksum)})`
      : prefixMismatch
        ? `SS58 prefix mismatch (got ${prefix}, expected ${expectedPrefix})`
        : null,
  };
}

/**
 * Derive a deterministic synthetic Bittensor SS58 hotkey from a seed label (for offline tests & demos).
 * NEVER uses or represents real mainnet coldkey/hotkey material.
 */
export function deriveSyntheticSs58(label, prefix = 42) {
  const pubkey = blake2b(`taoguard-synthetic-v1:${label}`, 32);
  return encodeSs58(pubkey, prefix);
}

/**
 * Bittensor Subtensor Epoch Tempo & Commit-Reveal v2/v3 planning calculator.
 * Computes exact Subtensor tempo cadence + deterministic Blake2b-256 weight commit hash.
 */
export function calculateCommitReveal({
  netuid = 1,
  currentBlock = 4500120,
  tempo = 360,
  revealPeriodEpochs = 1,
  blockTimeSeconds = 12,
  hotkey = '',
  uids = [0, 1, 2],
  weights = [21845, 21845, 21845],
  salt = [1337, 4242, 9001],
  versionKey = 1,
} = {}) {
  if (!Number.isInteger(netuid) || netuid < 0) throw new RangeError('netuid must be a non-negative integer');
  if (!Number.isInteger(currentBlock) || currentBlock < 0) throw new RangeError('currentBlock must be >= 0');
  if (!Number.isInteger(tempo) || tempo < 1) throw new RangeError('tempo must be >= 1');
  if (!Number.isInteger(revealPeriodEpochs) || revealPeriodEpochs < 1) {
    throw new RangeError('revealPeriodEpochs must be >= 1');
  }
  if (!Array.isArray(uids) || !Array.isArray(weights) || uids.length !== weights.length || uids.length === 0) {
    throw new Error('uids and weights must be non-empty arrays of equal length');
  }

  // Subtensor tempo cadence uses (tempo + 1) blocks per epoch step, offset by (netuid + 1)
  const tempoPlusOne = tempo + 1;
  const blocksSinceLastStep = (currentBlock + netuid + 1) % tempoPlusOne;
  const blocksUntilNextEpoch = tempoPlusOne - blocksSinceLastStep;
  const nextEpochBlock = currentBlock + blocksUntilNextEpoch;
  const currentEpoch = Math.floor((currentBlock + netuid + 1) / tempoPlusOne);
  const revealTargetEpoch = currentEpoch + revealPeriodEpochs;
  const revealUnlockBlock = nextEpochBlock + (revealPeriodEpochs - 1) * tempoPlusOne;
  const revealExpiryBlock = revealUnlockBlock + tempoPlusOne;
  const blocksUntilReveal = revealUnlockBlock - currentBlock;
  const estMinutesUntilReveal = Number(((blocksUntilReveal * blockTimeSeconds) / 60).toFixed(2));

  // Quantize weights into Subtensor u16 range [0..65535]
  const quantizedWeights = weights.map((w) => {
    const n = Number(w);
    if (!Number.isFinite(n) || n < 0) throw new Error(`Invalid weight value: ${w}`);
    return n <= 1 && weights.some((v) => v > 0 && v <= 1) && weights.every((v) => v <= 1)
      ? Math.round(n * 65535)
      : Math.min(65535, Math.round(n));
  });

  const normalizedSalt = Array.isArray(salt)
    ? salt.map((s) => Math.max(0, Math.min(65535, Math.round(Number(s) || 0))))
    : Array.from(new TextEncoder().encode(String(salt))).slice(0, 32);

  const hotkeyCheck = hotkey ? validateSs58(hotkey, { expectedPrefix: 42 }) : null;
  const canonicalPayload = JSON.stringify({
    scheme: 'bittensor-commit-reveal-v2-blake2b256',
    netuid,
    hotkey: hotkeyCheck?.publicKeyHex ?? (hotkey || '0x' + '00'.repeat(32)),
    uids: uids.map((u) => Math.round(Number(u))),
    weightsU16: quantizedWeights,
    salt: normalizedSalt,
    versionKey: Math.round(Number(versionKey) || 0),
  });

  const commitHash = '0x' + bytesToHex(blake2b(canonicalPayload, 32));

  return {
    netuid,
    currentBlock,
    tempo,
    tempoPlusOne,
    currentEpoch,
    blocksSinceLastStep,
    blocksUntilNextEpoch,
    nextEpochBlock,
    revealPeriodEpochs,
    revealTargetEpoch,
    revealUnlockBlock,
    revealExpiryBlock,
    blocksUntilReveal,
    estMinutesUntilReveal,
    commitHash,
    quantizedWeightsU16: quantizedWeights,
    saltVector: normalizedSalt,
    hotkeyValidation: hotkeyCheck,
    note: 'Uses deterministic Blake2b-256 commitment matching Subtensor CRv2 structure; mainnet CRv3 adds drand timelock encryption over reveal epoch.',
  };
}
