#!/usr/bin/env python3
"""Hardened pre-import Python CLI for KaiaGuard-MCP v1.0.0.

Verifies pinned SHA-256 digests, O_NOFOLLOW non-symlink status, and POSIX
non-world-writable permissions on all companion Python modules BEFORE
importing them. Zero external dependencies, -O -B -W error clean.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

PY_DIR = Path(__file__).resolve().parent
STAGE_ROOT = PY_DIR.parent

COMPANION_SHA256_PINS = {
    "python/kaiaguard_crypto.py": "85299969c1bc80899d561d9fe6a2ce208888f882561c5eaf94492bc1866774fb",
    "python/kaiaguard_engine.py": "9c68d0e904a1f6b69682c40ba9c282458f0b40e69238f4736371746d42c6e420",
}

_FORBIDDEN_OUT_RE = re.compile(
    r"(?:^|[\\/])(?:\.env|[^\\/]*secret[^\\/]*|[^\\/]*token[^\\/]*|[^\\/]*passwd[^\\/]*|[^\\/]*key[^\\/]*|[^\\/]*cred[^\\/]*|[^\\/]*kaggle[^\\/]*)(?:$|[\\/])",
    re.IGNORECASE,
)
_FORBIDDEN_SYS_RE = re.compile(
    r"^(?:/etc/|/root/|/proc/|/sys/|/dev/|c:\\windows\\|c:\\users\\)",
    re.IGNORECASE,
)


class CliError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


def _read_regular_nofollow(file_path: Path) -> bytes:
    try:
        lst = os.lstat(file_path)
    except OSError as exc:
        raise CliError("COMPANION_MISSING", f"Missing file: {file_path} ({exc})", 2) from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise CliError("COMPANION_SYMLINK_OR_NONFILE", f"Refusing symlink or non-file: {file_path}", 2)
    if os.name != "nt" and (lst.st_mode & 0o002) != 0:
        raise CliError("COMPANION_WORLD_WRITABLE", f"Refusing world-writable file: {file_path}", 2)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(file_path), flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise CliError("COMPANION_NONFILE", f"Refusing non-regular fd: {file_path}", 2)
        if os.name != "nt" and (fst.st_mode & 0o002) != 0:
            raise CliError("COMPANION_WORLD_WRITABLE", f"Refusing world-writable fd: {file_path}", 2)
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def verify_pinned_companions(root_dir: Path = STAGE_ROOT) -> bool:
    for rel_path, expected_sha in COMPANION_SHA256_PINS.items():
        full_path = root_dir.joinpath(*rel_path.split("/"))
        raw = _read_regular_nofollow(full_path)
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha:
            raise CliError(
                "COMPANION_SHA256_MISMATCH",
                f"Companion digest mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}",
                2,
            )
    return True


def validate_out_json_path(out_path: str) -> Path:
    if not isinstance(out_path, str) or not out_path.strip():
        raise CliError("OUT_PATH_EMPTY", "--out-json requires a non-empty .json file path", 2)
    raw = out_path.strip()
    if "\x00" in raw or ".." in raw:
        raise CliError("OUT_PATH_TRAVERSAL", "Path traversal is forbidden in --out-json", 2)
    if not raw.lower().endswith(".json"):
        raise CliError("OUT_PATH_EXT", "--out-json target must end with .json", 2)
    if _FORBIDDEN_SYS_RE.search(raw) or _FORBIDDEN_OUT_RE.search(raw):
        raise CliError("OUT_PATH_FORBIDDEN", "Forbidden system or secret-like path in --out-json", 2)
    return Path(raw).resolve()


def _parse_args(argv: list[str]) -> dict[str, Any]:
    if len(argv) == 0:
        raise CliError(
            "NO_ACTION_SPECIFIED",
            "Specify one action: --version, --self-test, --suite-digest, --audit-source <file>, or --audit-json <pillar> <file>",
            3,
        )
    opts: dict[str, Any] = {"action": None, "input_path": None, "pillar": None, "out_json": None}
    forbidden = {"--vast", "--vast-api-key", "--token", "--api-key", "--secret", "--password", "--push-github"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in forbidden or arg.startswith(("--vast", "--token", "--secret")):
            raise CliError("FORBIDDEN_FLAG", f"Forbidden flag: {arg}", 2)
        if arg == "--out-json":
            if i + 1 >= len(argv):
                raise CliError("MISSING_OUT_JSON", "--out-json requires a file path", 2)
            i += 1
            opts["out_json"] = validate_out_json_path(argv[i])
        elif arg == "--version":
            opts["action"] = "version"
        elif arg == "--self-test":
            opts["action"] = "self-test"
        elif arg == "--suite-digest":
            opts["action"] = "suite-digest"
        elif arg == "--audit-source":
            if i + 1 >= len(argv):
                raise CliError("MISSING_INPUT", "--audit-source requires a file path", 2)
            i += 1
            opts["action"] = "audit-source"
            opts["input_path"] = argv[i]
        elif arg == "--audit-json":
            if i + 2 >= len(argv):
                raise CliError("MISSING_INPUT", "--audit-json requires <pillar> <file.json>", 2)
            opts["action"] = "audit-json"
            opts["pillar"] = argv[i + 1]
            opts["input_path"] = argv[i + 2]
            i += 2
        else:
            raise CliError("UNKNOWN_FLAG", f"Unknown argument: {arg}", 2)
        i += 1
    if opts["action"] is None:
        raise CliError("NO_ACTION_SPECIFIED", "No valid CLI action specified", 3)
    return opts


def main(argv: list[str] | None = None) -> int:
    opts = _parse_args(sys.argv[1:] if argv is None else argv)
    # Verify companion hashes, O_NOFOLLOW, and permissions BEFORE importing!
    verify_pinned_companions(STAGE_ROOT)

    if str(PY_DIR) not in sys.path:
        sys.path.insert(0, str(PY_DIR))
    import kaiaguard_engine as eng  # noqa: E402

    action = opts["action"]
    payload: dict[str, Any]
    if action == "version":
        payload = {
            "ok": True,
            "service": eng.SERVICE_NAME,
            "version": eng.ENGINE_VERSION,
            "protocol_version": eng.PROTOCOL_VERSION,
            "chain_ids": {
                "mainnet": eng.KAIA_MAINNET_CHAIN_ID,
                "kairos_testnet": eng.KAIROS_TESTNET_CHAIN_ID,
            },
            "rules": eng.RULE_COUNTS,
        }
    elif action == "self-test":
        suite = eng.run_calibration_suite()
        if not suite["all_matched"]:
            raise CliError("SELF_TEST_FAILED", "Calibration suite mismatch", 1)
        payload = suite
    elif action == "suite-digest":
        suite = eng.run_calibration_suite()
        payload = {
            "ok": suite["all_matched"],
            "suite_digest_sha256": suite["suite_digest_sha256"],
            "rule_catalog_sha256": suite["rule_catalog_sha256"],
            "fixtures": [
                {"fixture_id": r["fixture_id"], "canonical_sha256": r["canonical_sha256"]}
                for r in suite["results"]
            ],
        }
    elif action == "audit-source":
        raw = _read_regular_nofollow(Path(opts["input_path"]).resolve()).decode("utf-8")
        payload = eng.audit_kaia_source(raw, Path(opts["input_path"]).name)
    elif action == "audit-json":
        raw = _read_regular_nofollow(Path(opts["input_path"]).resolve()).decode("utf-8")
        parsed = json.loads(raw)
        pillar = opts["pillar"]
        if pillar == "fee_delegation":
            payload = eng.audit_fee_delegation(parsed)
        elif pillar == "gasless_kip247":
            payload = eng.verify_gasless_bundle(parsed)
        elif pillar == "account_keys":
            payload = eng.audit_account_keys(parsed)
        else:
            raise CliError("UNKNOWN_PILLAR", f"Unsupported pillar: {pillar}", 2)
    else:
        raise CliError("UNKNOWN_ACTION", f"Unknown action: {action}", 2)

    out_text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if opts["out_json"] is not None:
        opts["out_json"].write_text(out_text, encoding="utf-8")
    sys.stdout.write(out_text)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CliError as err:
        sys.stderr.write(json.dumps({"ok": False, "error": err.code, "message": str(err)}) + "\n")
        raise SystemExit(err.exit_code)
