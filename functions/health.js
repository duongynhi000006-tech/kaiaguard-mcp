// Stateless Cloudflare Pages Function: GET/OPTIONS /health
// Pure Web-Standard JS ESM (Workers-native, Uint8Array-only).

import { getHealthPayload } from "../lib/kaiaguard_mcp_core.mjs";

const BASE_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, OPTIONS",
  "access-control-allow-headers": "content-type"
};

export async function onRequest(context) {
  const method = context.request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: BASE_HEADERS });
  }
  if (method !== "GET") {
    return new Response(
      JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED", allowed: ["GET", "OPTIONS"] }),
      { status: 405, headers: { ...BASE_HEADERS, allow: "GET, OPTIONS" } }
    );
  }
  return new Response(JSON.stringify(getHealthPayload()), { status: 200, headers: BASE_HEADERS });
}
