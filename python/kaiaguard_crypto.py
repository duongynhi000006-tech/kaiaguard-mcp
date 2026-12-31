"""Pure Python 3.10+ stdlib cryptographic mirror for KaiaGuard-MCP v1.0.0.

Implements FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, original Ethereum/Kaia
Keccak-256 (0x01 padding), EIP-55 checksumming, domain-separated 0x00/0x01
SHA-256 Merkle proofs, and canonical JSON digests bit-exact with JS ESM.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from typing import Any

KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

KECCAK_RHO = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

MASK64 = 0xFFFFFFFFFFFFFFFF
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def utf8_bytes(data: bytes | bytearray | str) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return str(data).encode("utf-8")


def bytes_to_hex(data: bytes) -> str:
    return data.hex()


def hex_to_bytes(hex_str: str) -> bytes:
    clean = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    if len(clean) % 2 != 0 or not _HEX_RE.match(clean):
        raise ValueError("INVALID_HEX_INPUT")
    return bytes.fromhex(clean)


def sha256_bytes(data: bytes | bytearray | str) -> bytes:
    return hashlib.sha256(utf8_bytes(data)).digest()


def sha256_hex(data: bytes | bytearray | str) -> str:
    return hashlib.sha256(utf8_bytes(data)).hexdigest()


def hmac_sha256_bytes(key: bytes | bytearray | str, message: bytes | bytearray | str) -> bytes:
    return hmac.new(utf8_bytes(key), utf8_bytes(message), hashlib.sha256).digest()


def hmac_sha256_hex(key: bytes | bytearray | str, message: bytes | bytearray | str) -> str:
    return hmac_sha256_bytes(key, message).hex()


def _rotl64(x: int, n: int) -> int:
    if n == 0:
        return x & MASK64
    return ((x << n) | (x >> (64 - n))) & MASK64


def _keccak_f1600(state: list[int]) -> None:
    for r in range(24):
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x + 4) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            state[i] = (state[i] ^ d[i % 5]) & MASK64

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                new_x = y
                new_y = (2 * x + 3 * y) % 5
                b[new_x + 5 * new_y] = _rotl64(state[idx], KECCAK_RHO[idx])

        for y in range(5):
            row = 5 * y
            for x in range(5):
                state[row + x] = (
                    b[row + x]
                    ^ ((~b[row + ((x + 1) % 5)] & MASK64) & b[row + ((x + 2) % 5)])
                ) & MASK64

        state[0] = (state[0] ^ KECCAK_RC[r]) & MASK64


def keccak256_bytes(data: bytes | bytearray | str) -> bytes:
    msg = utf8_bytes(data)
    rate = 136
    state = [0] * 25
    rem = len(msg) % rate
    padded = bytearray(len(msg) + (rate - rem))
    padded[: len(msg)] = msg
    padded[len(msg)] ^= 0x01
    padded[-1] ^= 0x80

    for offset in range(0, len(padded), rate):
        for lane in range(rate // 8):
            base = offset + lane * 8
            val = int.from_bytes(padded[base : base + 8], "little")
            state[lane] = (state[lane] ^ val) & MASK64
        _keccak_f1600(state)

    out = bytearray(32)
    for lane in range(4):
        out[lane * 8 : (lane + 1) * 8] = state[lane].to_bytes(8, "little")
    return bytes(out)


def keccak256_hex(data: bytes | bytearray | str) -> str:
    return keccak256_bytes(data).hex()


def to_eip55_address(address: Any) -> str | None:
    if not isinstance(address, str) or not _ADDR_RE.match(address):
        return None
    lower = address[2:].lower()
    hash_hex = keccak256_hex(lower)
    chars = ["0x"]
    for i, ch in enumerate(lower):
        if "a" <= ch <= "f" and int(hash_hex[i], 16) >= 8:
            chars.append(ch.upper())
        else:
            chars.append(ch)
    return "".join(chars)


def is_valid_evm_address(address: Any, require_checksum: bool = False) -> bool:
    if not isinstance(address, str) or not _ADDR_RE.match(address):
        return False
    body = address[2:]
    expected = to_eip55_address(address)
    if require_checksum:
        return address == expected
    if body == body.lower() or body == body.upper():
        return True
    return address == expected


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("NON_FINITE_NUMBER")
        if value == 0.0:
            return "0"
        if value.is_integer():
            return str(int(value))
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys())
        parts = [
            json.dumps(str(k), ensure_ascii=False) + ":" + canonical_json(value[k])
            for k in keys
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"UNSUPPORTED_CANONICAL_TYPE:{type(value).__name__}")


def canonical_sha256(value: Any) -> str:
    return sha256_hex(canonical_json(value))


def merkle_leaf_hash(leaf_data: bytes | bytearray | str) -> bytes:
    return sha256_bytes(b"\x00" + utf8_bytes(leaf_data))


def merkle_node_hash(left_bytes: bytes, right_bytes: bytes) -> bytes:
    return sha256_bytes(b"\x01" + left_bytes + right_bytes)


def compute_merkle_root_hex(leaves: list[str]) -> str:
    if not isinstance(leaves, list) or len(leaves) == 0:
        raise ValueError("EMPTY_MERKLE_LEAVES")
    level = [merkle_leaf_hash(leaf) for leaf in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(merkle_node_hash(left, right))
        level = nxt
    return level[0].hex()


def build_merkle_proof_hex(leaves: list[str], index: int) -> dict[str, Any]:
    if not isinstance(leaves, list) or len(leaves) == 0:
        raise ValueError("EMPTY_MERKLE_LEAVES")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= len(leaves):
        raise ValueError("MERKLE_INDEX_OUT_OF_RANGE")
    level = [merkle_leaf_hash(leaf) for leaf in leaves]
    idx = index
    proof = []
    while len(level) > 1:
        if idx % 2 == 0:
            sib_idx = idx + 1 if idx + 1 < len(level) else idx
        else:
            sib_idx = idx - 1
        proof.append(level[sib_idx].hex())
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(merkle_node_hash(left, right))
        level = nxt
        idx //= 2
    return {
        "root_hex": level[0].hex(),
        "index": index,
        "total_leaves": len(leaves),
        "proof_hex": proof,
    }


def verify_merkle_proof_hex(
    leaf_data: str,
    index: int,
    total_leaves: int,
    proof_hex: list[str],
    expected_root_hex: str,
) -> dict[str, Any]:
    if isinstance(total_leaves, bool) or not isinstance(total_leaves, int) or total_leaves <= 0:
        return {"ok": False, "reason": "INVALID_TOTAL_LEAVES"}
    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= total_leaves:
        return {"ok": False, "reason": "INDEX_OUT_OF_RANGE"}
    if not isinstance(proof_hex, list):
        return {"ok": False, "reason": "INVALID_PROOF_ARRAY"}
    expected_steps = 0
    width = total_leaves
    while width > 1:
        expected_steps += 1
        width = (width + 1) // 2
    if len(proof_hex) != expected_steps:
        return {
            "ok": False,
            "reason": "EXTRA_PROOF_NODES" if len(proof_hex) > expected_steps else "INCOMPLETE_AUDIT_PATH",
        }
    if not isinstance(expected_root_hex, str) or not _HEX64_RE.match(expected_root_hex):
        return {"ok": False, "reason": "INVALID_EXPECTED_ROOT"}
    cur = merkle_leaf_hash(leaf_data)
    idx = index
    for step in proof_hex:
        if not isinstance(step, str) or not _HEX64_RE.match(step):
            return {"ok": False, "reason": "INVALID_PROOF_HEX"}
        sib = hex_to_bytes(step)
        cur = merkle_node_hash(cur, sib) if idx % 2 == 0 else merkle_node_hash(sib, cur)
        idx //= 2
    computed = cur.hex()
    return {
        "ok": computed == expected_root_hex,
        "computed_root_hex": computed,
        "reason": "OK" if computed == expected_root_hex else "ROOT_MISMATCH",
    }


def compute_sender_tx_hash(tx_payload: dict[str, Any]) -> str:
    canonical_payload = {
        "chain_id": tx_payload.get("chain_id"),
        "data_sha256": str(tx_payload.get("data_sha256") or "").lower(),
        "from": str(tx_payload.get("from") or "").lower(),
        "gas_limit": str(tx_payload.get("gas_limit")),
        "nonce": str(tx_payload.get("nonce")),
        "to": str(tx_payload.get("to") or "").lower(),
        "tx_type": str(tx_payload.get("tx_type") or "").lower(),
        "value_wei": str(tx_payload.get("value_wei")),
    }
    return "0x" + keccak256_hex("KAIA_SENDER_TX_V1:" + canonical_json(canonical_payload))
