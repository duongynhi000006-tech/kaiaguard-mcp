// Stateless Cloudflare Pages Function: POST/OPTIONS /mcp (MCP 2025-03-26)
// Pure Web-Standard JS ESM (Workers-native, Uint8Array-only).

import { MAX_MCP_BODY_BYTES, handleMcpJsonRpcPayload } from "../lib/kaiaguard_mcp_core.mjs";

const BASE_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type, mcp-protocol-version"
};

export async function onRequest(context) {
  const method = context.request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: BASE_HEADERS });
  }
  if (method !== "POST") {
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Use POST for MCP JSON-RPC" } }),
      { status: 405, headers: { ...BASE_HEADERS, allow: "POST, OPTIONS" } }
    );
  }
  const clHeader = context.request.headers.get("content-length");
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > MAX_MCP_BODY_BYTES) {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Content-Length exceeds 65536 byte limit" } }),
        { status: 413, headers: BASE_HEADERS }
      );
    }
  }
  const rawBody = await context.request.text();
  const out = handleMcpJsonRpcPayload(rawBody);
  if (out.status === 204) {
    return new Response(null, { status: 204, headers: BASE_HEADERS });
  }
  return new Response(JSON.stringify(out.body), { status: out.status, headers: BASE_HEADERS });
}
