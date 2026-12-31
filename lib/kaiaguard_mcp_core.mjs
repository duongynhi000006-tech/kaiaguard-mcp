// Stateless MCP 2025-03-26 JSON-RPC 2.0 handler for KaiaGuard-MCP v1.0.0.
// Pure Web-Standard JS ESM (Workers-native, Uint8Array-only).

import {
  ENGINE_VERSION,
  KAIA_MAINNET_CHAIN_ID,
  KAIROS_TESTNET_CHAIN_ID,
  PROTOCOL_VERSION,
  RULE_COUNTS,
  SERVICE_NAME,
  auditAccountKeys,
  auditFeeDelegation,
  auditKaiaSource,
  runCalibrationSuite,
  verifyGaslessBundle
} from "./kaiaguard_engine.mjs";

export const MAX_MCP_BODY_BYTES = 65536;
const TEXT_ENCODER = new TextEncoder();

export const MCP_TOOLS = Object.freeze([
  {
    name: "kaiaguard_audit_fee_delegation",
    description: "Audit Kaia native Fee Delegation (TxTypeFeeDelegated* 0x09..0x3a) relayer policy, BigInt gas/wei drain caps, Keccak-256 SenderTxHash binding, and 0x00/0x01 Merkle + RFC 4231 HMAC receipts (FDEL-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true
    }
  },
  {
    name: "kaiaguard_verify_gasless_bundle",
    description: "Verify KIP-247 / KIP-245 atomic Gas Abstraction bundles via kaia_sendRawTransactions, canonical GaslessSwapRouter pinning, Fee-on-Transfer exclusion, BigInt solvency, and exact GaslessApproveTx bounds (KIPG-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true
    }
  },
  {
    name: "kaiaguard_audit_account_keys",
    description: "Audit Kaia AccountKeyWeightedMultiSig / AccountKeyRoleBased isolation, canonical 0x3FD/0x3FE/0x3FF precompile handling, and LINE / mobile Mini Dapp WebView session security (ACCT-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true
    }
  },
  {
    name: "kaiaguard_audit_source",
    description: "Run comment-stripped static security analysis over Kaia Solidity contracts, fee-payer relayers, and Mini Dapp SDK code across KAIA-01..16 with OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      required: ["source"],
      properties: {
        source: { type: "string" },
        filename: { type: "string" }
      }
    }
  },
  {
    name: "kaiaguard_suite_summary",
    description: "Execute all 8 deterministic synthetic calibration fixtures across all 34 KaiaGuard-MCP rules and return bit-exact canonical SHA-256 digests.",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
]);

export function getHealthPayload() {
  return {
    ok: true,
    service: SERVICE_NAME,
    version: ENGINE_VERSION,
    protocol_version: PROTOCOL_VERSION,
    stateless: true,
    chain_ids: {
      mainnet: KAIA_MAINNET_CHAIN_ID,
      kairos_testnet: KAIROS_TESTNET_CHAIN_ID
    },
    rules: RULE_COUNTS,
    tools: MCP_TOOLS.map((t) => t.name)
  };
}

function jsonRpcError(id, code, message) {
  return {
    jsonrpc: "2.0",
    id: id !== undefined ? id : null,
    error: { code, message }
  };
}

export function handleMcpJsonRpcPayload(rawBody) {
  if (typeof rawBody !== "string") {
    return { status: 400, body: jsonRpcError(null, -32700, "Body must be UTF-8 JSON string") };
  }
  const byteLen = TEXT_ENCODER.encode(rawBody).length;
  if (byteLen > MAX_MCP_BODY_BYTES) {
    return { status: 413, body: jsonRpcError(null, -32600, "Payload exceeds 65536 byte limit") };
  }
  let req;
  try {
    req = JSON.parse(rawBody);
  } catch {
    return { status: 400, body: jsonRpcError(null, -32700, "Parse error: invalid JSON") };
  }
  if (!req || typeof req !== "object" || Array.isArray(req) || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return { status: 400, body: jsonRpcError(req && req.id !== undefined ? req.id : null, -32600, "Invalid JSON-RPC 2.0 request") };
  }

  const id = req.id !== undefined ? req.id : null;
  const method = req.method;
  const params = req.params && typeof req.params === "object" ? req.params : {};

  if (method === "notifications/initialized") {
    return { status: 204, body: null };
  }
  if (method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }
  if (method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: SERVICE_NAME, version: ENGINE_VERSION }
        }
      }
    };
  }
  if (method === "tools/list") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { tools: MCP_TOOLS }
      }
    };
  }
  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    let result;
    if (toolName === "kaiaguard_audit_fee_delegation") {
      result = auditFeeDelegation(args);
    } else if (toolName === "kaiaguard_verify_gasless_bundle") {
      result = verifyGaslessBundle(args);
    } else if (toolName === "kaiaguard_audit_account_keys") {
      result = auditAccountKeys(args);
    } else if (toolName === "kaiaguard_audit_source") {
      if (typeof args.source !== "string") {
        return { status: 200, body: jsonRpcError(id, -32602, "kaiaguard_audit_source requires string 'source'") };
      }
      result = auditKaiaSource(args.source, args.filename || "input.sol");
    } else if (toolName === "kaiaguard_suite_summary") {
      result = runCalibrationSuite();
    } else {
      return { status: 200, body: jsonRpcError(id, -32601, "Unknown tool: " + String(toolName)) };
    }
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(result) }],
          structuredContent: result
        }
      }
    };
  }

  return { status: 200, body: jsonRpcError(id, -32601, "Method not found: " + method) };
}
