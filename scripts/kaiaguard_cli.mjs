#!/usr/bin/env node
// Hardened pre-import CLI for KaiaGuard-MCP v1.0.0.
// Verifies pinned SHA-256, O_NOFOLLOW non-symlink status, and POSIX non-world-writable
// permissions on all companion modules BEFORE importing them.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const CLI_DIR = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(CLI_DIR, "..");

export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/kaiaguard_crypto.mjs": "fb6fc2fdd667ebd063f55e732afda15216048c0c1944f00b11ac6281711cd651",
  "lib/kaiaguard_engine.mjs": "03554aeadba7b2fc8780b1ecdaec16101902c8b9c503ef89f6b209e6bacf1184",
  "lib/kaiaguard_mcp_core.mjs": "926c432e16198cb6f96242c2badccfbb1c13fc88b6e0490db9d4ff81584c83a0"
});

const FORBIDDEN_OUT_RE = /(?:^|[\\/])(?:\.env|[^\\/]*secret[^\\/]*|[^\\/]*token[^\\/]*|[^\\/]*passwd[^\\/]*|[^\\/]*key[^\\/]*|[^\\/]*cred[^\\/]*|[^\\/]*kaggle[^\\/]*)(?:$|[\\/])/i;
const FORBIDDEN_SYS_RE = /^(?:\/etc\/|\/root\/|\/proc\/|\/sys\/|\/dev\/|c:\\windows\\|c:\\users\\)/i;

class CliError extends Error {
  constructor(code, message, exitCode = 2) {
    super(message);
    this.code = code;
    this.exitCode = exitCode;
  }
}

function readRegularFileNoFollow(filePath) {
  let lstat;
  try {
    lstat = fs.lstatSync(filePath);
  } catch (err) {
    throw new CliError("COMPANION_MISSING", `Missing file: ${filePath} (${err.code || err.message})`, 2);
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new CliError("COMPANION_SYMLINK_OR_NONFILE", `Refusing symlink or non-file: ${filePath}`, 2);
  }
  if (process.platform !== "win32" && (lstat.mode & 0o002) !== 0) {
    throw new CliError("COMPANION_WORLD_WRITABLE", `Refusing world-writable file: ${filePath}`, 2);
  }
  const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new CliError("COMPANION_NONFILE", `Refusing non-regular file descriptor: ${filePath}`, 2);
    }
    if (process.platform !== "win32" && (fstat.mode & 0o002) !== 0) {
      throw new CliError("COMPANION_WORLD_WRITABLE", `Refusing world-writable fd: ${filePath}`, 2);
    }
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function verifyPinnedCompanions(rootDir = STAGE_ROOT) {
  for (const [relPath, expectedSha] of Object.entries(COMPANION_SHA256_PINS)) {
    const fullPath = path.resolve(rootDir, relPath);
    const bytes = readRegularFileNoFollow(fullPath);
    const actualSha = crypto.createHash("sha256").update(bytes).digest("hex");
    if (actualSha !== expectedSha) {
      throw new CliError(
        "COMPANION_SHA256_MISMATCH",
        `Companion digest mismatch for ${relPath}: expected ${expectedSha}, got ${actualSha}`,
        2
      );
    }
  }
  return true;
}

export function validateOutJsonPath(outPath) {
  if (typeof outPath !== "string" || outPath.trim().length === 0) {
    throw new CliError("OUT_PATH_EMPTY", "--out-json requires a non-empty .json file path", 2);
  }
  const raw = outPath.trim();
  if (raw.includes("\0") || raw.includes("..")) {
    throw new CliError("OUT_PATH_TRAVERSAL", "Path traversal is forbidden in --out-json", 2);
  }
  if (!raw.toLowerCase().endsWith(".json")) {
    throw new CliError("OUT_PATH_EXT", "--out-json target must end with .json", 2);
  }
  if (FORBIDDEN_SYS_RE.test(raw) || FORBIDDEN_OUT_RE.test(raw)) {
    throw new CliError("OUT_PATH_FORBIDDEN", "Forbidden system or secret-like path in --out-json", 2);
  }
  return path.resolve(raw);
}

function parseArgs(argv) {
  if (argv.length === 0) {
    throw new CliError("NO_ACTION_SPECIFIED", "Specify one action: --version, --self-test, --suite-digest, --audit-source <file>, --audit-json <pillar> <file>, or --verify-stage", 3);
  }
  const opts = {
    action: null,
    inputPath: null,
    pillar: null,
    outJson: null
  };
  const forbiddenFlags = new Set(["--vast", "--vast-api-key", "--token", "--api-key", "--secret", "--password", "--push-github"]);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (forbiddenFlags.has(arg) || arg.startsWith("--vast") || arg.startsWith("--token") || arg.startsWith("--secret")) {
      throw new CliError("FORBIDDEN_FLAG", `Forbidden flag: ${arg}`, 2);
    }
    if (arg === "--out-json") {
      if (i + 1 >= argv.length) {
        throw new CliError("MISSING_OUT_JSON", "--out-json requires a file path", 2);
      }
      opts.outJson = validateOutJsonPath(argv[++i]);
      continue;
    }
    if (arg === "--version") {
      opts.action = "version";
      continue;
    }
    if (arg === "--self-test") {
      opts.action = "self-test";
      continue;
    }
    if (arg === "--suite-digest") {
      opts.action = "suite-digest";
      continue;
    }
    if (arg === "--verify-stage") {
      opts.action = "verify-stage";
      continue;
    }
    if (arg === "--audit-source") {
      if (i + 1 >= argv.length) {
        throw new CliError("MISSING_INPUT", "--audit-source requires a source file path", 2);
      }
      opts.action = "audit-source";
      opts.inputPath = argv[++i];
      continue;
    }
    if (arg === "--audit-json") {
      if (i + 2 >= argv.length) {
        throw new CliError("MISSING_INPUT", "--audit-json requires <fee_delegation|gasless_kip247|account_keys> <file.json>", 2);
      }
      opts.action = "audit-json";
      opts.pillar = argv[++i];
      opts.inputPath = argv[++i];
      continue;
    }
    throw new CliError("UNKNOWN_FLAG", `Unknown argument: ${arg}`, 2);
  }
  if (!opts.action) {
    throw new CliError("NO_ACTION_SPECIFIED", "No valid CLI action specified", 3);
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  // Always verify all pinned companions BEFORE any dynamic import!
  verifyPinnedCompanions(STAGE_ROOT);

  const engineMod = await import(pathToFileURL(path.join(STAGE_ROOT, "lib", "kaiaguard_engine.mjs")).href);

  let payload;
  if (opts.action === "version") {
    payload = {
      ok: true,
      service: engineMod.SERVICE_NAME,
      version: engineMod.ENGINE_VERSION,
      protocol_version: engineMod.PROTOCOL_VERSION,
      chain_ids: {
        mainnet: engineMod.KAIA_MAINNET_CHAIN_ID,
        kairos_testnet: engineMod.KAIROS_TESTNET_CHAIN_ID
      },
      rules: engineMod.RULE_COUNTS
    };
  } else if (opts.action === "self-test") {
    const suite = engineMod.runCalibrationSuite();
    if (!suite.all_matched) {
      throw new CliError("SELF_TEST_FAILED", "Calibration suite mismatch", 1);
    }
    payload = suite;
  } else if (opts.action === "suite-digest") {
    const suite = engineMod.runCalibrationSuite();
    payload = {
      ok: suite.all_matched,
      suite_digest_sha256: suite.suite_digest_sha256,
      rule_catalog_sha256: suite.rule_catalog_sha256,
      fixtures: suite.results.map((r) => ({
        fixture_id: r.fixture_id,
        canonical_sha256: r.canonical_sha256
      }))
    };
  } else if (opts.action === "audit-source") {
    const raw = readRegularFileNoFollow(path.resolve(opts.inputPath)).toString("utf8");
    payload = engineMod.auditKaiaSource(raw, path.basename(opts.inputPath));
  } else if (opts.action === "audit-json") {
    const raw = readRegularFileNoFollow(path.resolve(opts.inputPath)).toString("utf8");
    const parsed = JSON.parse(raw);
    if (opts.pillar === "fee_delegation") {
      payload = engineMod.auditFeeDelegation(parsed);
    } else if (opts.pillar === "gasless_kip247") {
      payload = engineMod.verifyGaslessBundle(parsed);
    } else if (opts.pillar === "account_keys") {
      payload = engineMod.auditAccountKeys(parsed);
    } else {
      throw new CliError("UNKNOWN_PILLAR", `Unsupported pillar: ${opts.pillar}`, 2);
    }
  } else if (opts.action === "verify-stage") {
    const sumsPath = path.join(STAGE_ROOT, "SHA256SUMS.txt");
    const lines = readRegularFileNoFollow(sumsPath).toString("utf8").split("\n").filter(Boolean);
    const verified = [];
    for (const line of lines) {
      const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
      if (!m) {
        throw new CliError("BAD_SUMS_LINE", `Malformed SHA256SUMS line: ${line}`, 2);
      }
      const target = path.resolve(STAGE_ROOT, m[2]);
      const digest = crypto.createHash("sha256").update(readRegularFileNoFollow(target)).digest("hex");
      if (digest !== m[1]) {
        throw new CliError("STAGE_HASH_MISMATCH", `Hash mismatch for ${m[2]}`, 2);
      }
      verified.push(m[2]);
    }
    payload = { ok: true, stage_root: path.basename(STAGE_ROOT), verified_files: verified.length };
  }

  const outText = JSON.stringify(payload, null, 2) + "\n";
  if (opts.outJson) {
    fs.writeFileSync(opts.outJson, outText, { encoding: "utf8", mode: 0o644 });
  }
  process.stdout.write(outText);
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  try {
    await main();
  } catch (err) {
    const code = err instanceof CliError ? err.code : "CLI_ERROR";
    const exitCode = err instanceof CliError ? err.exitCode : 1;
    process.stderr.write(JSON.stringify({ ok: false, error: code, message: String(err?.message || err) }) + "\n");
    process.exit(exitCode);
  }
}
