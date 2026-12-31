#!/usr/bin/env node
// Deterministic Pure-ASCII 1-Page Letter PDF builder & verifier for KaiaGuard-MCP v1.0.0.
// Generates PDF 1.4 (612 x 792 pts, Helvetica / Helvetica-Bold / Courier, zero JS, zero encryption,
// zero non-ASCII bytes, zero CRLF) with --check bit-exact verification.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const STAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PDF_REL = "public/KaiaGuard_MCP_Kaia_IOK_20k_Proposal.pdf";
const PDF_PATH = path.join(STAGE_ROOT, "public", "KaiaGuard_MCP_Kaia_IOK_20k_Proposal.pdf");

function pdfEsc(str) {
  for (let i = 0; i < str.length; i += 1) {
    if (str.charCodeAt(i) > 127) {
      throw new Error(`NON_ASCII_IN_PDF_TEXT:${str}`);
    }
  }
  return str.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

export function buildProposalPdfBytes() {
  const cmds = [];
  const rgbFill = (r, g, b) => cmds.push(`${r} ${g} ${b} rg`);
  const rgbStroke = (r, g, b) => cmds.push(`${r} ${g} ${b} RG`);
  const rectFill = (x, y, w, h, r, g, b) => {
    rgbFill(r, g, b);
    cmds.push(`${x} ${y} ${w} ${h} re f`);
  };
  const rectStroke = (x, y, w, h, r, g, b, lw = 0.75) => {
    cmds.push(`${lw} w`);
    rgbStroke(r, g, b);
    cmds.push(`${x} ${y} ${w} ${h} re S`);
  };
  const hline = (x1, x2, y, r, g, b, lw = 0.7) => {
    cmds.push(`${lw} w`);
    rgbStroke(r, g, b);
    cmds.push(`${x1} ${y} m ${x2} ${y} l S`);
  };
  const text = (font, size, x, y, str, r = 0.1, g = 0.13, b = 0.17) => {
    rgbFill(r, g, b);
    cmds.push(`BT /${font} ${size} Tf 1 0 0 1 ${x} ${y} Tm (${pdfEsc(str)}) Tj ET`);
  };

  // Page header banner (612 x 792 Letter; margins left=36, right=576 -> usable width=540pt)
  rectFill(0, 712, 612, 80, 0.05, 0.09, 0.12);
  rectFill(0, 709, 612, 3, 0.75, 0.94, 0.04); // Kaia lime accent bar

  text("F2", 16.5, 36, 764, "KaiaGuard-MCP v1.0.0 - Kaia IOK Program Infrastructure Proposal", 0.95, 0.98, 0.99);
  text("F1", 9.0, 36, 747, "Offline Fee Delegation, KIP-247/KIP-245 Gas Abstraction, AccountKey & LINE Mini Dapp Security Verifier + MCP Server", 0.76, 0.85, 0.89);
  text("F3", 8.0, 36, 728, "Applicant: Nguyen Quang Huy (Vietnam) | Email: duongynhi000005@gmail.com | Telegram: @nhi2183 | License: MIT", 0.75, 0.94, 0.04);

  // Top KPI strip (4 crisp boxes, 129pt wide x 38pt tall, 8pt gap -> 4*129 + 3*8 = 540pt)
  const kpis = [
    { val: "$20,000 USD", sub: "Equiv. KAIA (12w / 3 Milestones)" },
    { val: "34 Rules", sub: "6+6+6+16 (4 Kaia Pillars)" },
    { val: "5 MCP Tools", sub: "Stateless Edge /health + /mcp" },
    { val: "$10,000 Pilot", sub: "Optional 5-Week Phase-1 Track" }
  ];
  kpis.forEach((k, idx) => {
    const bx = 36 + idx * 137;
    rectFill(bx, 658, 129, 39, 0.95, 0.97, 0.98);
    rectStroke(bx, 658, 129, 39, 0.80, 0.86, 0.89, 0.7);
    text("F2", 11.5, bx + 8, 681, k.val, 0.05, 0.14, 0.18);
    text("F1", 7.1, bx + 8, 667, k.sub, 0.30, 0.38, 0.44);
  });

  // Section 1: Problem & Ecosystem Fit
  text("F2", 10.5, 36, 639, "1. Problem & Kaia Ecosystem Fit (Mainnet 8217, Kairos 1001 & LINE Mini Dapps)", 0.06, 0.16, 0.21);
  hline(36, 576, 634, 0.75, 0.82, 0.86, 0.7);
  const s1 = [
    "Kaia's high-adoption onboarding stack relies on native Fee Delegation (TxTypeFeeDelegated* 0x09..0x3a), KIP-247/KIP-245",
    "atomic Gas Abstraction bundles (LendTx + GaslessApproveTx + GaslessSwapTx via kaia_sendRawTransactions), decoupled",
    "AccountKeyWeightedMultiSig/AccountKeyRoleBased keys, custom precompiles (0x3FD/0x3FE/0x3FF), and LINE Mini Dapp",
    "WebViews. Generic EVM linters miss these Kaia-specific surfaces, leaving dApps exposed to relayer gas-drain griefing,",
    "SenderTxHash payload swaps, Fee-on-Transfer repayment breaks, MaxUint256 blind signing, and hot-key role reuse."
  ];
  s1.forEach((line, idx) => text("F1", 8.6, 36, 621 - idx * 11.5, line));

  // Section 2: Delivered Working Architecture (v1.0.0 Already Built & Open-Source)
  text("F2", 10.5, 36, 556, "2. Delivered v1.0.0 Architecture: 34 Deterministic Rules + 5 Stateless MCP Tools", 0.06, 0.16, 0.21);
  hline(36, 576, 551, 0.75, 0.82, 0.86, 0.7);

  // Pillar Table (header + 4 rows, exact x coords: 42, 132, 186, 224)
  rectFill(36, 533, 540, 14, 0.08, 0.14, 0.18);
  text("F2", 8.0, 42, 537, "Pillar", 0.96, 0.98, 0.99);
  text("F2", 8.0, 134, 537, "Rule IDs", 0.96, 0.98, 0.99);
  text("F2", 8.0, 192, 537, "Cnt", 0.96, 0.98, 0.99);
  text("F2", 8.0, 220, 537, "Protocol-Native Verification Coverage (JS ESM == Python 3.10+ Bit-Exact)", 0.96, 0.98, 0.99);

  const pRows = [
    ["Fee Delegation", "FDEL-01..06", "6", "Chain 8217/1001, TxType 0x09..3a, BigInt gas/wei cap, SenderTxHash, Merkle"],
    ["KIP-247 Gasless", "KIPG-01..06", "6", "kaia_sendRawTransactions nonce+1, GSR pin, non-FoT ERC-20, exact approve"],
    ["AccountKey+WebView", "ACCT-01..06", "6", "AccountKey 0x01..05, MultiSig anti-SPOF, RoleBased, 0x3FD..3FF, WebView"],
    ["Static SARIF 2.1.0", "KAIA-01..16", "16", "Comment-stripped Solidity/Relayer/Mini-Dapp (ecrecover, tx.origin, MaxUint256)"]
  ];
  pRows.forEach((r, idx) => {
    const ry = 516 - idx * 17;
    rectFill(36, ry, 540, 17, idx % 2 === 0 ? 0.97 : 1.0, idx % 2 === 0 ? 0.98 : 1.0, idx % 2 === 0 ? 0.99 : 1.0);
    rectStroke(36, ry, 540, 17, 0.86, 0.90, 0.92, 0.5);
    text("F2", 7.8, 42, ry + 5.5, r[0]);
    text("F3", 7.5, 134, ry + 5.5, r[1], 0.08, 0.32, 0.14);
    text("F2", 7.8, 195, ry + 5.5, r[2]);
    text("F1", 7.3, 220, ry + 5.5, r[3]);
  });

  text("F1", 8.0, 36, 449, "5/5 MCP Tools (POST /mcp): kaiaguard_audit_fee_delegation, kaiaguard_verify_gasless_bundle, kaiaguard_audit_account_keys,");
  text("F1", 8.0, 36, 438, "kaiaguard_audit_source, kaiaguard_suite_summary. Zero runtime deps, zero Buffer/node: in edge workers, zero telemetry.");

  // Section 3: Go-To-Market, Ecosystem Adoption KPIs & Verifiable Deliverables
  text("F2", 10.5, 36, 417, "3. Kaia & LINE Mini Dapp Adoption KPIs (IOK Measurable Outcomes)", 0.06, 0.16, 0.21);
  hline(36, 576, 412, 0.75, 0.82, 0.86, 0.7);
  const kpiLines = [
    "- CI & SARIF Adoption: >= 30 Kaia Mainnet (8217) / LINE Mini Dapp repositories running KaiaGuard SARIF 2.1.0 GitHub Actions.",
    "- Relayer & Gasless Hardening: >= 20 audited Fee-Delegated relayer and KIP-247 GaslessSwapRouter configs with 0 drain bugs.",
    "- Builder Starter Kits: >= 10 MIT Kairos (1001) -> Mainnet (8217) hardened Mini Dapp, Paymaster, and RoleBased key templates.",
    "- AI Agent & Developer Usage: >= 50 weekly stateless MCP tool invocations across Kaia builders (privacy-preserving edge counts)."
  ];
  kpiLines.forEach((line, idx) => text("F1", 8.3, 36, 399 - idx * 12, line));

  // Section 4: Milestone Plan & Budget ($20,000 USD equiv. KAIA | $10,000 Pilot Option)
  text("F2", 10.5, 36, 338, "4. Milestone Schedule & Budget ($20,000 USD Equiv. KAIA | $10,000 5-Week Pilot Option)", 0.06, 0.16, 0.21);
  hline(36, 576, 333, 0.75, 0.82, 0.86, 0.7);

  rectFill(36, 315, 540, 14, 0.08, 0.14, 0.18);
  text("F2", 8.0, 42, 319, "Milestone", 0.96, 0.98, 0.99);
  text("F2", 8.0, 122, 319, "Concrete Open-Source Deliverables & Verification Criteria", 0.96, 0.98, 0.99);
  text("F2", 8.0, 466, 319, "Weeks", 0.96, 0.98, 0.99);
  text("F2", 8.0, 520, 319, "Budget", 0.96, 0.98, 0.99);

  const mRows = [
    ["M1: Core CI/GSR", "Kairos 1001 & Mainnet 8217 GitHub Action, KIP-247 GSR registry packs, Fee-Payer blueprints", "Wks 1-4", "$7,000"],
    ["M2: Mini Dapp", "LINE Mini Dapp WebView security templates, AccountKeyRoleBased rotation kits, edge MCP docs", "Wks 5-8", "$7,000"],
    ["M3: Adoption", "10+ MIT starter repos, >=20 audited relayer/gasless configs, >=30 SARIF CI repos, KPI report", "Wks 9-12", "$6,000"]
  ];
  mRows.forEach((r, idx) => {
    const ry = 297 - idx * 18;
    rectFill(36, ry, 540, 18, idx % 2 === 0 ? 0.97 : 1.0, idx % 2 === 0 ? 0.98 : 1.0, idx % 2 === 0 ? 0.99 : 1.0);
    rectStroke(36, ry, 540, 18, 0.86, 0.90, 0.92, 0.5);
    text("F2", 7.8, 42, ry + 6, r[0]);
    text("F1", 7.6, 122, ry + 6, r[1]);
    text("F1", 7.8, 466, ry + 6, r[2]);
    text("F2", 8.0, 520, ry + 6, r[3], 0.06, 0.30, 0.12);
  });

  // Total & Pilot summary bar (wide separation so zero overlap!)
  rectFill(36, 240, 540, 19, 0.92, 0.96, 0.90);
  rectStroke(36, 240, 540, 19, 0.50, 0.68, 0.35, 0.8);
  text("F2", 8.2, 42, 246.5, "TOTAL REQUESTED (3 MILESTONES, 0% EQUITY)", 0.06, 0.22, 0.08);
  text("F2", 8.2, 466, 246.5, "12 Wks", 0.06, 0.22, 0.08);
  text("F2", 8.5, 520, 246.5, "$20,000", 0.06, 0.22, 0.08);

  text("F1", 7.9, 36, 224, "Optional Phase-1 Pilot Track: $10,000 USD equiv. KAIA (5 weeks) delivering M1 Core CI/SARIF + live Kairos/Mainnet blueprints.");

  // Section 5: Provenance, Verification & Links
  text("F2", 10.5, 36, 200, "5. Security Verification, Honest Provenance & Contact", 0.06, 0.16, 0.21);
  hline(36, 576, 195, 0.75, 0.82, 0.86, 0.7);
  const s5 = [
    "- Dual-Runtime Parity: Pure Web-Standard JS ESM and Pure Python 3.10+ stdlib engines share identical SHA-256 calibration",
    "  digests across 8 offline vectors (F01..F08, explicitly tagged synthetic_calibration_fixture: true) and 0 comment-trap FPs.",
    "- Hardened Supply Chain: Pre-import SHA-256 companion pins, O_NOFOLLOW symlink & POSIX world-writable blocks, strict",
    "  default-src 'none' CSP, zero client-side JavaScript, and verified airgapped read-only sandbox execution.",
    "- Applicant & Links: Nguyen Quang Huy (Solo Open-Source Maintainer, Vietnam; $0 prior funding; ready for KYC on approval).",
    "  GitHub: https://github.com/duongynhi000006-tech/kaiaguard-mcp | Live Edge MCP: https://kaiaguard-mcp.pages.dev",
    "  Direct Contact: duongynhi000005@gmail.com | Telegram: @nhi2183 | IOK Portal: https://www.kaia.io/iok-submission"
  ];
  s5.forEach((line, idx) => text("F1", 8.1, 36, 182 - idx * 12, line));

  // Bottom footer bar
  hline(36, 576, 62, 0.75, 0.82, 0.86, 0.8);
  text("F1", 7.6, 36, 48, "KaiaGuard-MCP v1.0.0 (MIT) | Kaia Mainnet (8217) & Kairos Testnet (1001) | Prepared for Kaia DLT Foundation IOK Program", 0.35, 0.42, 0.48);
  text("F3", 7.4, 36, 35, "Contact: duongynhi000005@gmail.com | Telegram: @nhi2183 | https://kaiaguard-mcp.pages.dev | Page 1 of 1", 0.25, 0.33, 0.39);

  const streamContent = cmds.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
    `7 0 obj\n<< /Length ${Buffer.byteLength(streamContent, "ascii")} >>\nstream\n${streamContent}endstream\nendobj\n`
  ];

  // Pure-ASCII deterministic PDF 1.4 header (no binary comment bytes > 127)
  let pdf = "%PDF-1.4\n% Pure-ASCII deterministic PDF\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, "ascii"));
    pdf += obj;
  }
  const xrefPos = Buffer.byteLength(pdf, "ascii");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, "ascii");
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  const checkOnly = process.argv.includes("--check");
  const expectedBytes = buildProposalPdfBytes();
  const expectedSha = crypto.createHash("sha256").update(expectedBytes).digest("hex");
  if (checkOnly) {
    if (!fs.existsSync(PDF_PATH)) {
      process.stderr.write(JSON.stringify({ ok: false, error: "PDF_MISSING", path: PDF_REL }) + "\n");
      process.exit(2);
    }
    const onDisk = fs.readFileSync(PDF_PATH);
    const actualSha = crypto.createHash("sha256").update(onDisk).digest("hex");
    if (actualSha !== expectedSha) {
      process.stderr.write(JSON.stringify({ ok: false, error: "PDF_DRIFT", expected: expectedSha, actual: actualSha }) + "\n");
      process.exit(2);
    }
    process.stdout.write(JSON.stringify({ ok: true, mode: "check", path: PDF_REL, bytes: onDisk.length, sha256: actualSha }) + "\n");
  } else {
    fs.mkdirSync(path.dirname(PDF_PATH), { recursive: true });
    fs.writeFileSync(PDF_PATH, expectedBytes);
    process.stdout.write(JSON.stringify({ ok: true, mode: "write", path: PDF_REL, bytes: expectedBytes.length, sha256: expectedSha }) + "\n");
  }
}
