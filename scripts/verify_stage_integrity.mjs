#!/usr/bin/env node
// Independent custody & hygiene verifier for Stage 1 (kaia_20k_kaiaguard_clean_public_stage).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const STAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function walkStage(rootDir, curDir = rootDir, acc = []) {
  const entries = fs.readdirSync(curDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const ent of entries) {
    const full = path.join(curDir, ent.name);
    const rel = path.relative(rootDir, full).replace(/\\/g, "/");
    const lst = fs.lstatSync(full);
    if (lst.isSymbolicLink()) {
      throw new Error(`SYMLINK_FORBIDDEN:${rel}`);
    }
    if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
      throw new Error(`WORLD_WRITABLE_FORBIDDEN:${rel}`);
    }
    if (lst.isDirectory()) {
      if (ent.name === "__pycache__" || ent.name === ".git" || ent.name === "node_modules") {
        throw new Error(`FORBIDDEN_DIR:${rel}`);
      }
      walkStage(rootDir, full, acc);
    } else if (lst.isFile()) {
      if (ent.name === "wrangler.toml" || ent.name.endsWith(".pyc")) {
        throw new Error(`FORBIDDEN_FILE:${rel}`);
      }
      acc.push(rel);
    } else {
      throw new Error(`NON_REGULAR_ENTRY:${rel}`);
    }
  }
  return acc;
}

function readNoFollow(filePath) {
  const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function verifyStageIntegrity(rootDir = STAGE_ROOT) {
  const allFiles = walkStage(rootDir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (!allFiles.includes("SHA256SUMS.txt")) {
    throw new Error("MISSING_SHA256SUMS");
  }
  const sumsBytes = readNoFollow(path.join(rootDir, "SHA256SUMS.txt"));
  const sumsText = sumsBytes.toString("utf8");
  const lines = sumsText.split("\n").filter(Boolean);
  const trackedMap = new Map();
  for (const line of lines) {
    const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!m) {
      throw new Error(`MALFORMED_SUMS_LINE:${line}`);
    }
    if (trackedMap.has(m[2])) {
      throw new Error(`DUPLICATE_SUMS_ENTRY:${m[2]}`);
    }
    trackedMap.set(m[2], m[1]);
  }

  const diskTracked = allFiles.filter((f) => f !== "SHA256SUMS.txt");
  if (diskTracked.length !== trackedMap.size) {
    throw new Error(`TRACKED_COUNT_MISMATCH:disk=${diskTracked.length},sums=${trackedMap.size}`);
  }

  let totalBytes = sumsBytes.length;
  const inclLines = [];
  for (const rel of allFiles) {
    const buf = readNoFollow(path.join(rootDir, rel));
    // Pure-ASCII & LF check across ALL files (including PDF!)
    for (let i = 0; i < buf.length; i += 1) {
      if (buf[i] > 127) {
        throw new Error(`NON_ASCII_BYTE:${rel}:offset=${i}:byte=${buf[i]}`);
      }
      if (buf[i] === 0x0d) {
        throw new Error(`CRLF_BYTE_FORBIDDEN:${rel}:offset=${i}`);
      }
    }
    const sha = crypto.createHash("sha256").update(buf).digest("hex");
    if (rel !== "SHA256SUMS.txt") {
      totalBytes += buf.length;
      const expected = trackedMap.get(rel);
      if (!expected) {
        throw new Error(`UNTRACKED_FILE:${rel}`);
      }
      if (sha !== expected) {
        throw new Error(`SHA256_MISMATCH:${rel}:expected=${expected}:actual=${sha}`);
      }
    }
    inclLines.push(`${sha}  ${rel}\n`);
  }

  const sumsSha = crypto.createHash("sha256").update(sumsBytes).digest("hex");
  const inclSha = crypto.createHash("sha256").update(inclLines.join(""), "utf8").digest("hex");

  return {
    ok: true,
    stage: path.basename(rootDir),
    total_files: allFiles.length,
    tracked_files: diskTracked.length,
    total_bytes: totalBytes,
    sha256sums_sha256: sumsSha,
    incl_sha256: inclSha,
    non_ascii_bytes: 0,
    crlf_bytes: 0,
    wrangler_toml_present: false
  };
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  try {
    const res = verifyStageIntegrity(STAGE_ROOT);
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    process.stderr.write(JSON.stringify({ ok: false, error: String(err?.message || err) }) + "\n");
    process.exit(2);
  }
}
