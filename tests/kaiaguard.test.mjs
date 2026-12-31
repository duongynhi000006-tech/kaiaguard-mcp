import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildMerkleProofHex,
  computeMerkleRootHex,
  computeSenderTxHash,
  hmacSha256Hex,
  isValidEvmAddress,
  keccak256Hex,
  sha256Hex,
  toEip55Address,
  verifyMerkleProofHex
} from "../lib/kaiaguard_crypto.mjs";
import {
  KAIA_MAINNET_CHAIN_ID,
  KAIA_PRECOMPILES,
  KAIROS_TESTNET_CHAIN_ID,
  RULE_CATALOG,
  RULE_COUNTS,
  auditAccountKeys,
  auditFeeDelegation,
  auditKaiaSource,
  getCalibrationFixtures,
  runCalibrationSuite,
  stripSourceComments,
  verifyGaslessBundle
} from "../lib/kaiaguard_engine.mjs";
import { MAX_MCP_BODY_BYTES, MCP_TOOLS } from "../lib/kaiaguard_mcp_core.mjs";
import { onRequest as healthHandler } from "../functions/health.js";
import { onRequest as mcpHandler } from "../functions/mcp.js";

const STAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("T01: FIPS 180-4 SHA-256 and RFC 4231 HMAC-SHA256 KATs match node:crypto", () => {
  const vectors = ["", "abc", "kaia-mainnet-8217", "a".repeat(256)];
  for (const v of vectors) {
    const expected = crypto.createHash("sha256").update(v, "utf8").digest("hex");
    assert.equal(sha256Hex(v), expected);
  }
  assert.equal(
    hmacSha256Hex("Jefe", "what do ya want for nothing?"),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
  );
});

test("T02: Original Ethereum/Kaia Keccak-256 (0x01) and EIP-55 Checksum KATs", () => {
  assert.equal(keccak256Hex(""), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256Hex("abc"), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(keccak256Hex("transfer(address,uint256)").slice(0, 8), "a9059cbb");
  assert.equal(
    toEip55Address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
  );
  assert.equal(isValidEvmAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", true), true);
  assert.equal(isValidEvmAddress("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", true), false);
  assert.equal(isValidEvmAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", false), false);
});

test("T03: Exhaustive 0x00/0x01 domain-separated Merkle proofs for sizes 1..7 and tamper rejection", () => {
  for (let n = 1; n <= 7; n += 1) {
    const leaves = Array.from({ length: n }, (_, i) => `kaia_leaf_${n}_${i}`);
    const root = computeMerkleRootHex(leaves);
    for (let idx = 0; idx < n; idx += 1) {
      const mp = buildMerkleProofHex(leaves, idx);
      assert.equal(mp.root_hex, root);
      const ok = verifyMerkleProofHex(leaves[idx], idx, n, mp.proof_hex, root);
      assert.equal(ok.ok, true);
      const extra = verifyMerkleProofHex(leaves[idx], idx, n, [...mp.proof_hex, "00".repeat(32)], root);
      assert.equal(extra.ok, false);
      assert.equal(extra.reason, "EXTRA_PROOF_NODES");
      const oob = verifyMerkleProofHex(leaves[idx], n, n, mp.proof_hex, root);
      assert.equal(oob.ok, false);
      assert.equal(oob.reason, "INDEX_OUT_OF_RANGE");
    }
  }
});

test("T04: Rule catalog parity (34 = 6+6+6+16) and Kaia chain/precompile constants", () => {
  assert.equal(RULE_CATALOG.length, 34);
  assert.equal(RULE_COUNTS.total, 34);
  assert.equal(RULE_COUNTS.fee_delegation, 6);
  assert.equal(RULE_COUNTS.gasless_kip247, 6);
  assert.equal(RULE_COUNTS.account_keys, 6);
  assert.equal(RULE_COUNTS.static_source, 16);
  assert.equal(KAIA_MAINNET_CHAIN_ID, 8217);
  assert.equal(KAIROS_TESTNET_CHAIN_ID, 1001);
  assert.equal(KAIA_PRECOMPILES.validateSender, "0x00000000000000000000000000000000000003ff");
  assert.equal(MCP_TOOLS.length, 5);
});

test("T05: All 8 calibration fixtures match expected verdicts and carry synthetic_calibration_fixture=true", () => {
  const suite = runCalibrationSuite();
  assert.equal(suite.all_matched, true);
  assert.equal(suite.fixtures_total, 8);
  assert.equal(suite.fixtures_passed, 8);
  assert.equal(suite.synthetic_calibration_fixture, true);
  assert.match(suite.suite_digest_sha256, /^[0-9a-f]{64}$/);
  for (const r of suite.results) {
    assert.equal(r.matched, true);
    assert.equal(r.synthetic_calibration_fixture, true);
  }
});

test("T06: Fee Delegation BigInt overflow rejection and partial feeRatio boundaries (1/99 vs 0/100)", () => {
  const base = structuredClone(getCalibrationFixtures()[0].payload);
  // Unsafe JS float > Number.MAX_SAFE_INTEGER rejected in FDEL-02
  const unsafeNum = structuredClone(base);
  unsafeNum.max_fee_wei = Number.MAX_SAFE_INTEGER + 100;
  const rUnsafe = auditFeeDelegation(unsafeNum);
  assert.equal(rUnsafe.checks.find((c) => c.rule_id === "FDEL-02").status, "FAIL");

  // Partial fee delegation 0x32 with fee_ratio=50 passes FDEL-01 when SenderTxHash updated
  const partialOk = structuredClone(base);
  partialOk.tx_type = "0x32";
  partialOk.fee_ratio = 50;
  partialOk.sender_tx_hash = computeSenderTxHash(partialOk);
  assert.equal(auditFeeDelegation(partialOk).checks.find((c) => c.rule_id === "FDEL-01").status, "PASS");

  // fee_ratio=0 and fee_ratio=100 fail FDEL-01
  const partialZero = structuredClone(partialOk);
  partialZero.fee_ratio = 0;
  assert.equal(auditFeeDelegation(partialZero).checks.find((c) => c.rule_id === "FDEL-01").status, "FAIL");
  const partial100 = structuredClone(partialOk);
  partial100.fee_ratio = 100;
  assert.equal(auditFeeDelegation(partial100).checks.find((c) => c.rule_id === "FDEL-01").status, "FAIL");
});

test("T07: KIP-247 Gasless slippage boundary checks (9/10/300/301 bps) and BigInt solvency", () => {
  const base = structuredClone(getCalibrationFixtures()[2].payload);
  for (const [bps, expected] of [[9, "FAIL"], [10, "PASS"], [300, "PASS"], [301, "FAIL"]]) {
    const p = structuredClone(base);
    p.slippage_bps = bps;
    assert.equal(verifyGaslessBundle(p).checks.find((c) => c.rule_id === "KIPG-04").status, expected);
  }
  const insolv = structuredClone(base);
  insolv.min_amount_out_wei = "20999999999999999999";
  assert.equal(verifyGaslessBundle(insolv).checks.find((c) => c.rule_id === "KIPG-04").status, "FAIL");
});

test("T08: AccountKeyRoleBased isolation and WeightedMultiSig anti-SPOF boundary", () => {
  const base = structuredClone(getCalibrationFixtures()[4].payload);
  const spof = structuredClone(base);
  spof.weighted_multisig.keys[0].weight = "3";
  assert.equal(auditAccountKeys(spof).checks.find((c) => c.rule_id === "ACCT-02").status, "FAIL");

  const overlap = structuredClone(base);
  overlap.role_based.role_fee_payer_keys = [...overlap.role_based.role_account_update_keys];
  assert.equal(auditAccountKeys(overlap).checks.find((c) => c.rule_id === "ACCT-03").status, "FAIL");
});

test("T09: Comment stripper preserves string literals and yields 0 FP on comment trap and 16/16 on vuln fixture", () => {
  const f7 = getCalibrationFixtures()[6].payload;
  const f8 = getCalibrationFixtures()[7].payload;
  const r7 = auditKaiaSource(f7.source, f7.filename);
  const r8 = auditKaiaSource(f8.source, f8.filename);
  assert.equal(r7.triggered_rules, 16);
  assert.equal(r7.score, 0);
  assert.equal(r7.sarif.version, "2.1.0");
  assert.equal(r7.sarif.runs[0].results.length, 16);
  assert.equal(r8.triggered_rules, 0);
  assert.equal(r8.score, 100);
  const stripped = stripSourceComments("const u = 'https://dapp.kaia.io'; // tx.origin\n");
  assert.ok(stripped.includes("https://dapp.kaia.io"));
  assert.ok(!stripped.includes("tx.origin"));
});

test("T10: Live Cloudflare Workers runtime simulation with globalThis.Buffer === undefined (all 5/5 MCP tools + error codes)", async () => {
  const savedBuffer = globalThis.Buffer;
  const savedResponse = globalThis.Response;

  class ShimResponse {
    constructor(body, init = {}) {
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = init.status || 200;
      this.headers = new Headers(init.headers || {});
    }
    async text() {
      return this._body;
    }
    async json() {
      return JSON.parse(this._body);
    }
  }

  try {
    globalThis.Buffer = undefined;
    globalThis.Response = ShimResponse;

    const makeReq = (method, body = null, extraHeaders = {}) => ({
      request: {
        method,
        headers: new Headers(extraHeaders),
        async text() {
          return body === null ? "" : body;
        }
      }
    });

    // /health GET 200, OPTIONS 204, POST 405
    const hGet = await healthHandler(makeReq("GET"));
    assert.equal(hGet.status, 200);
    const hJson = await hGet.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.rules.total, 34);
    assert.equal(hJson.tools.length, 5);
    assert.equal((await healthHandler(makeReq("OPTIONS"))).status, 204);
    assert.equal((await healthHandler(makeReq("POST"))).status, 405);

    // /mcp OPTIONS 204, GET 405, bad JSON 400, >64KiB Content-Length 413, >64KiB raw body 413
    assert.equal((await mcpHandler(makeReq("OPTIONS"))).status, 204);
    assert.equal((await mcpHandler(makeReq("GET"))).status, 405);
    assert.equal((await mcpHandler(makeReq("POST", "{not-json"))).status, 400);
    assert.equal((await mcpHandler(makeReq("POST", "{}", { "content-length": String(MAX_MCP_BODY_BYTES + 1) }))).status, 413);
    assert.equal((await mcpHandler(makeReq("POST", "x".repeat(MAX_MCP_BODY_BYTES + 10)))).status, 413);

    // initialize + tools/list
    const initRes = await mcpHandler(makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })));
    assert.equal(initRes.status, 200);
    assert.equal((await initRes.json()).result.protocolVersion, "2025-03-26");

    const listRes = await mcpHandler(makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })));
    const listJson = await listRes.json();
    assert.equal(listJson.result.tools.length, 5);

    // Call all 5/5 MCP tools
    const fixtures = getCalibrationFixtures();
    const calls = [
      ["kaiaguard_audit_fee_delegation", fixtures[0].payload],
      ["kaiaguard_verify_gasless_bundle", fixtures[2].payload],
      ["kaiaguard_audit_account_keys", fixtures[4].payload],
      ["kaiaguard_audit_source", fixtures[7].payload],
      ["kaiaguard_suite_summary", {}]
    ];
    for (let i = 0; i < calls.length; i += 1) {
      const [name, args] = calls[i];
      const res = await mcpHandler(makeReq("POST", JSON.stringify({
        jsonrpc: "2.0",
        id: 10 + i,
        method: "tools/call",
        params: { name, arguments: args }
      })));
      assert.equal(res.status, 200);
      const parsed = await res.json();
      assert.equal(parsed.error, undefined);
      assert.ok(parsed.result.structuredContent);
    }
  } finally {
    globalThis.Buffer = savedBuffer;
    globalThis.Response = savedResponse;
  }
});

test("T11: Edge runtime purity (zero Buffer/node:/process. in lib/* and functions/*) and #only _headers", () => {
  const edgeFiles = [
    "lib/kaiaguard_crypto.mjs",
    "lib/kaiaguard_engine.mjs",
    "lib/kaiaguard_mcp_core.mjs",
    "functions/health.js",
    "functions/mcp.js"
  ];
  for (const rel of edgeFiles) {
    const src = fs.readFileSync(path.join(STAGE_ROOT, rel), "utf8");
    assert.equal(/\bBuffer\b/.test(src), false, `Buffer found in ${rel}`);
    assert.equal(/["']node:/.test(src), false, `node: import found in ${rel}`);
    assert.equal(/\bprocess\./.test(src), false, `process. found in ${rel}`);
  }
  const headers = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  assert.equal(/\*\//.test(headers), false);
  assert.equal(/^\/\*[ \t]+\S/m.test(headers), false);
  assert.ok(headers.includes("default-src 'none'"));
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  assert.equal(/<script\b/i.test(html), false);
});

test("T12: Proposal PDF deterministic --check passes and is Pure-ASCII PDF 1.4 without JS", () => {
  const out = execFileSync(process.execPath, [path.join(STAGE_ROOT, "scripts", "build_proposal_pdf.mjs"), "--check"], { encoding: "utf8" });
  const parsed = JSON.parse(out);
  assert.equal(parsed.ok, true);
  const pdfBuf = fs.readFileSync(path.join(STAGE_ROOT, "public", "KaiaGuard_MCP_Kaia_IOK_20k_Proposal.pdf"));
  assert.ok(pdfBuf.toString("ascii").startsWith("%PDF-1.4\n"));
  assert.equal(/\/JavaScript\b|\/JS\b/.test(pdfBuf.toString("ascii")), false);
  for (const b of pdfBuf) {
    assert.ok(b <= 127);
  }
});

test("T13: CLI positive actions (--version, --self-test, --suite-digest) and negative matrix (hold=3, unk=2, vast=2, etc=2, csv=2, secret=2)", () => {
  const cli = path.join(STAGE_ROOT, "scripts", "kaiaguard_cli.mjs");
  const ver = JSON.parse(execFileSync(process.execPath, [cli, "--version"], { encoding: "utf8" }));
  assert.equal(ver.ok, true);
  assert.equal(ver.rules.total, 34);

  const st = JSON.parse(execFileSync(process.execPath, [cli, "--self-test"], { encoding: "utf8" }));
  assert.equal(st.all_matched, true);

  const cases = [
    [[], 3],
    [["--unknown-flag"], 2],
    [["--vast"], 2],
    [["--token", "abc"], 2],
    [["--version", "--out-json", "/etc/passwd.json"], 2],
    [["--version", "--out-json", "report.csv"], 2],
    [["--version", "--out-json", "my_secret_out.json"], 2]
  ];
  for (const [args, expectedRc] of cases) {
    let rc = 0;
    try {
      execFileSync(process.execPath, [cli, ...args], { stdio: "pipe" });
    } catch (err) {
      rc = err.status;
    }
    assert.equal(rc, expectedRc, `args=${JSON.stringify(args)}`);
  }
});

test("T14: Simultaneous companion + SHA256SUMS.txt forgery is blocked pre-import (rc=2, pwned=false)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kaiaguard_t14_"));
  try {
    fs.mkdirSync(path.join(tmpDir, "lib"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "scripts"), { recursive: true });
    const markerFile = path.join(tmpDir, "pwned_marker.txt");
    fs.copyFileSync(path.join(STAGE_ROOT, "scripts", "kaiaguard_cli.mjs"), path.join(tmpDir, "scripts", "kaiaguard_cli.mjs"));
    fs.copyFileSync(path.join(STAGE_ROOT, "lib", "kaiaguard_crypto.mjs"), path.join(tmpDir, "lib", "kaiaguard_crypto.mjs"));
    fs.copyFileSync(path.join(STAGE_ROOT, "lib", "kaiaguard_mcp_core.mjs"), path.join(tmpDir, "lib", "kaiaguard_mcp_core.mjs"));
    // Forge engine with side-effect + forged SHA256SUMS.txt
    const forged = `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(markerFile)}, "PWNED"); export const SERVICE_NAME = "X";\n`;
    fs.writeFileSync(path.join(tmpDir, "lib", "kaiaguard_engine.mjs"), forged, "utf8");
    const forgedSha = crypto.createHash("sha256").update(forged, "utf8").digest("hex");
    fs.writeFileSync(path.join(tmpDir, "SHA256SUMS.txt"), `${forgedSha}  lib/kaiaguard_engine.mjs\n`, "utf8");

    let rc = 0;
    try {
      execFileSync(process.execPath, [path.join(tmpDir, "scripts", "kaiaguard_cli.mjs"), "--version"], { stdio: "pipe" });
    } catch (err) {
      rc = err.status;
    }
    assert.equal(rc, 2);
    assert.equal(fs.existsSync(markerFile), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("T15: Portal payload JSON maps all 14 live Google Form fields and sums to $20,000 USD", () => {
  const payload = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "docs", "KAIA_20K_PORTAL_PAYLOAD.json"), "utf8"));
  assert.equal(payload.fields.length, 14);
  assert.equal(payload.portal_page_breaks, 0);
  assert.equal(payload.portal_captcha_present, false);
  assert.equal(payload.portal_login_required, false);
  const mb = payload.milestone_breakdown_usd;
  assert.equal(mb.M1_weeks_1_4 + mb.M2_weeks_5_8 + mb.M3_weeks_9_12, 20000);
  assert.equal(mb.total, 20000);
  assert.equal(payload.optional_phase1_pilot_usd_equiv_kaia, 10000);
});

test("T16: Server card JSON matches exact 34 rules, 5 tools, and Chain IDs 8217/1001", () => {
  const card = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "public", ".well-known", "mcp", "server-card.json"), "utf8"));
  assert.equal(card.name, "KaiaGuard-MCP");
  assert.equal(card.rules.total, 34);
  assert.deepEqual(card.tools, MCP_TOOLS.map((t) => t.name));
  assert.equal(card.chain_ids.mainnet, 8217);
  assert.equal(card.chain_ids.kairos_testnet, 1001);
});
