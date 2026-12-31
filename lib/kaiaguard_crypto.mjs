// Pure Web-Standard JS ESM cryptographic primitives for KaiaGuard-MCP v1.0.0.
// Workers-native Uint8Array implementation with zero external dependencies.
// Implements FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, original Ethereum/Kaia
// Keccak-256 (0x01 domain padding), EIP-55 address checksumming, domain-separated
// 0x00/0x01 SHA-256 Merkle proofs, and canonical JSON digests.

const TEXT_ENCODER = new TextEncoder();

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const SHA256_H0 = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];

const KECCAK_RHO = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14
];

const MASK64 = 0xffffffffffffffffn;

export function utf8Bytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  return TEXT_ENCODER.encode(String(input));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex).startsWith("0x") || String(hex).startsWith("0X")
    ? String(hex).slice(2)
    : String(hex);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("INVALID_HEX_INPUT");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...parts) {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function sha256Bytes(input) {
  const msg = utf8Bytes(input);
  const bitLen = BigInt(msg.length) * 8n;
  const rem = (msg.length + 9) % 64;
  const padLen = rem === 0 ? 0 : 64 - rem;
  const padded = new Uint8Array(msg.length + 9 + padLen);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  dv.setBigUint64(padded.length - 8, bitLen, false);

  const h = new Uint32Array(SHA256_H0);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];

    for (let i = 0; i < 64; i += 1) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    outDv.setUint32(i * 4, h[i], false);
  }
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hmacSha256Bytes(key, message) {
  const keyBytes = utf8Bytes(key);
  const msgBytes = utf8Bytes(message);
  const blockSize = 64;
  const kBlock = new Uint8Array(blockSize);
  if (keyBytes.length > blockSize) {
    kBlock.set(sha256Bytes(keyBytes), 0);
  } else {
    kBlock.set(keyBytes, 0);
  }
  const ipad = new Uint8Array(blockSize);
  const opad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i += 1) {
    ipad[i] = kBlock[i] ^ 0x36;
    opad[i] = kBlock[i] ^ 0x5c;
  }
  const inner = sha256Bytes(concatBytes(ipad, msgBytes));
  return sha256Bytes(concatBytes(opad, inner));
}

export function hmacSha256Hex(key, message) {
  return bytesToHex(hmacSha256Bytes(key, message));
}

function rotl64(x, n) {
  if (n === 0) {
    return x & MASK64;
  }
  const shift = BigInt(n);
  return ((x << shift) | (x >> (64n - shift))) & MASK64;
}

function keccakF1600(state) {
  const c = new Array(5).fill(0n);
  const d = new Array(5).fill(0n);
  const b = new Array(25).fill(0n);

  for (let round = 0; round < 24; round += 1) {
    // Theta
    for (let x = 0; x < 5; x += 1) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x += 1) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i += 1) {
      state[i] = (state[i] ^ d[i % 5]) & MASK64;
    }

    // Rho and Pi
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        const idx = x + 5 * y;
        const newX = y;
        const newY = (2 * x + 3 * y) % 5;
        b[newX + 5 * newY] = rotl64(state[idx], KECCAK_RHO[idx]);
      }
    }

    // Chi
    for (let y = 0; y < 5; y += 1) {
      const row = 5 * y;
      for (let x = 0; x < 5; x += 1) {
        state[row + x] = (b[row + x] ^ ((~b[row + ((x + 1) % 5)] & MASK64) & b[row + ((x + 2) % 5)])) & MASK64;
      }
    }

    // Iota
    state[0] = (state[0] ^ KECCAK_RC[round]) & MASK64;
  }
}

export function keccak256Bytes(input) {
  const msg = utf8Bytes(input);
  const rate = 136; // 1088 bits for Keccak-256
  const state = new Array(25).fill(0n);

  const rem = msg.length % rate;
  const paddedLen = msg.length + (rate - rem);
  const padded = new Uint8Array(paddedLen);
  padded.set(msg, 0);
  // Original Keccak-256 padding (0x01 ... 0x80), as used by Ethereum and Kaia
  padded[msg.length] ^= 0x01;
  padded[paddedLen - 1] ^= 0x80;

  for (let offset = 0; offset < paddedLen; offset += rate) {
    for (let lane = 0; lane < rate / 8; lane += 1) {
      let val = 0n;
      const base = offset + lane * 8;
      for (let k = 0; k < 8; k += 1) {
        val |= BigInt(padded[base + k]) << BigInt(k * 8);
      }
      state[lane] = (state[lane] ^ val) & MASK64;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  for (let lane = 0; lane < 4; lane += 1) {
    const val = state[lane];
    for (let k = 0; k < 8; k += 1) {
      out[lane * 8 + k] = Number((val >> BigInt(k * 8)) & 0xffn);
    }
  }
  return out;
}

export function keccak256Hex(input) {
  return bytesToHex(keccak256Bytes(input));
}

export function toEip55Address(address) {
  if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    return null;
  }
  const lower = address.slice(2).toLowerCase();
  const hashHex = keccak256Hex(lower);
  let out = "0x";
  for (let i = 0; i < 40; i += 1) {
    const ch = lower[i];
    if (ch >= "a" && ch <= "f" && parseInt(hashHex[i], 16) >= 8) {
      out += ch.toUpperCase();
    } else {
      out += ch;
    }
  }
  return out;
}

export function isValidEvmAddress(address, requireChecksum = false) {
  if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    return false;
  }
  const body = address.slice(2);
  const allLower = body === body.toLowerCase();
  const allUpper = body === body.toUpperCase();
  const expected = toEip55Address(address);
  if (requireChecksum) {
    return address === expected;
  }
  if (allLower || allUpper) {
    return true;
  }
  return address === expected;
}

export function canonicalJson(value) {
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("NON_FINITE_NUMBER");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  throw new Error("UNSUPPORTED_CANONICAL_TYPE:" + t);
}

export function canonicalSha256(value) {
  return sha256Hex(canonicalJson(value));
}

export function merkleLeafHash(leafData) {
  return sha256Bytes(concatBytes(new Uint8Array([0x00]), utf8Bytes(leafData)));
}

export function merkleNodeHash(leftBytes, rightBytes) {
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), leftBytes, rightBytes));
}

export function computeMerkleRootHex(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error("EMPTY_MERKLE_LEAVES");
  }
  let level = leaves.map((leaf) => merkleLeafHash(leaf));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(merkleNodeHash(left, right));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

export function buildMerkleProofHex(leaves, index) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error("EMPTY_MERKLE_LEAVES");
  }
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) {
    throw new Error("MERKLE_INDEX_OUT_OF_RANGE");
  }
  let level = leaves.map((leaf) => merkleLeafHash(leaf));
  let idx = index;
  const proof = [];
  while (level.length > 1) {
    const siblingIdx = idx % 2 === 0 ? (idx + 1 < level.length ? idx + 1 : idx) : idx - 1;
    proof.push(bytesToHex(level[siblingIdx]));
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(merkleNodeHash(left, right));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return {
    root_hex: bytesToHex(level[0]),
    index,
    total_leaves: leaves.length,
    proof_hex: proof
  };
}

export function verifyMerkleProofHex(leafData, index, totalLeaves, proofHex, expectedRootHex) {
  if (!Number.isInteger(totalLeaves) || totalLeaves <= 0) {
    return { ok: false, reason: "INVALID_TOTAL_LEAVES" };
  }
  if (!Number.isInteger(index) || index < 0 || index >= totalLeaves) {
    return { ok: false, reason: "INDEX_OUT_OF_RANGE" };
  }
  if (!Array.isArray(proofHex)) {
    return { ok: false, reason: "INVALID_PROOF_ARRAY" };
  }
  let expectedSteps = 0;
  let width = totalLeaves;
  while (width > 1) {
    expectedSteps += 1;
    width = Math.ceil(width / 2);
  }
  if (proofHex.length !== expectedSteps) {
    return { ok: false, reason: proofHex.length > expectedSteps ? "EXTRA_PROOF_NODES" : "INCOMPLETE_AUDIT_PATH" };
  }
  if (typeof expectedRootHex !== "string" || !/^[0-9a-f]{64}$/.test(expectedRootHex)) {
    return { ok: false, reason: "INVALID_EXPECTED_ROOT" };
  }
  let cur = merkleLeafHash(leafData);
  let idx = index;
  for (let i = 0; i < proofHex.length; i += 1) {
    const step = proofHex[i];
    if (typeof step !== "string" || !/^[0-9a-f]{64}$/.test(step)) {
      return { ok: false, reason: "INVALID_PROOF_HEX" };
    }
    const sib = hexToBytes(step);
    cur = idx % 2 === 0 ? merkleNodeHash(cur, sib) : merkleNodeHash(sib, cur);
    idx = Math.floor(idx / 2);
  }
  const computed = bytesToHex(cur);
  return {
    ok: computed === expectedRootHex,
    computed_root_hex: computed,
    reason: computed === expectedRootHex ? "OK" : "ROOT_MISMATCH"
  };
}

export function computeSenderTxHash(txPayload) {
  const canonicalPayload = {
    chain_id: txPayload.chain_id,
    data_sha256: String(txPayload.data_sha256 || "").toLowerCase(),
    from: String(txPayload.from || "").toLowerCase(),
    gas_limit: String(txPayload.gas_limit),
    nonce: String(txPayload.nonce),
    to: String(txPayload.to || "").toLowerCase(),
    tx_type: String(txPayload.tx_type || "").toLowerCase(),
    value_wei: String(txPayload.value_wei)
  };
  return "0x" + keccak256Hex("KAIA_SENDER_TX_V1:" + canonicalJson(canonicalPayload));
}
