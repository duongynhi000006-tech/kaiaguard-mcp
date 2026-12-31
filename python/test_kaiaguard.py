"""Comprehensive Pure Python 3.10+ unittest suite for KaiaGuard-MCP v1.0.0.

Zero bare assert statements (100% self.assert* so python3 -O -B -W error
keeps every check active). Includes AST purity verification across python/*.py.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

PY_DIR = Path(__file__).resolve().parent
STAGE_ROOT = PY_DIR.parent
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from kaiaguard_crypto import (  # noqa: E402
    build_merkle_proof_hex,
    compute_merkle_root_hex,
    compute_sender_tx_hash,
    hmac_sha256_hex,
    is_valid_evm_address,
    keccak256_hex,
    sha256_hex,
    to_eip55_address,
    verify_merkle_proof_hex,
)
from kaiaguard_engine import (  # noqa: E402
    KAIA_MAINNET_CHAIN_ID,
    KAIROS_TESTNET_CHAIN_ID,
    RULE_CATALOG,
    RULE_COUNTS,
    audit_account_keys,
    audit_fee_delegation,
    audit_kaia_source,
    get_calibration_fixtures,
    run_calibration_suite,
    strip_source_comments,
    verify_gasless_bundle,
)


class TestKaiaGuardPython(unittest.TestCase):
    def test_01_sha256_and_hmac_kats(self) -> None:
        self.assertEqual(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            hmac_sha256_hex("Jefe", "what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )

    def test_02_keccak256_and_eip55_kats(self) -> None:
        self.assertEqual(
            keccak256_hex(""),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            keccak256_hex("abc"),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )
        self.assertEqual(keccak256_hex("transfer(address,uint256)")[:8], "a9059cbb")
        self.assertEqual(
            to_eip55_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        )
        self.assertTrue(is_valid_evm_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", True))
        self.assertFalse(is_valid_evm_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", True))

    def test_03_merkle_exhaustive_and_tamper(self) -> None:
        for n in range(1, 8):
            leaves = [f"kaia_leaf_{n}_{i}" for i in range(n)]
            root = compute_merkle_root_hex(leaves)
            for idx in range(n):
                mp = build_merkle_proof_hex(leaves, idx)
                self.assertEqual(mp["root_hex"], root)
                res = verify_merkle_proof_hex(leaves[idx], idx, n, mp["proof_hex"], root)
                self.assertTrue(res["ok"])
                extra = verify_merkle_proof_hex(leaves[idx], idx, n, [*mp["proof_hex"], "00" * 32], root)
                self.assertFalse(extra["ok"])
                self.assertEqual(extra["reason"], "EXTRA_PROOF_NODES")

    def test_04_rule_counts_and_chains(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 34)
        self.assertEqual(RULE_COUNTS["total"], 34)
        self.assertEqual(KAIA_MAINNET_CHAIN_ID, 8217)
        self.assertEqual(KAIROS_TESTNET_CHAIN_ID, 1001)

    def test_05_calibration_suite_all_8(self) -> None:
        suite = run_calibration_suite()
        self.assertTrue(suite["all_matched"])
        self.assertEqual(suite["fixtures_total"], 8)
        self.assertEqual(suite["fixtures_passed"], 8)
        self.assertTrue(suite["synthetic_calibration_fixture"])
        self.assertEqual(len(suite["suite_digest_sha256"]), 64)

    def test_06_fee_delegation_boundaries(self) -> None:
        base = copy.deepcopy(get_calibration_fixtures()[0]["payload"])
        unsafe = copy.deepcopy(base)
        unsafe["max_fee_wei"] = 9007199254740991 + 100
        res = audit_fee_delegation(unsafe)
        fdel02 = [c for c in res["checks"] if c["rule_id"] == "FDEL-02"][0]
        self.assertEqual(fdel02["status"], "FAIL")

        part = copy.deepcopy(base)
        part["tx_type"] = "0x32"
        part["fee_ratio"] = 99
        part["sender_tx_hash"] = compute_sender_tx_hash(part)
        fdel01 = [c for c in audit_fee_delegation(part)["checks"] if c["rule_id"] == "FDEL-01"][0]
        self.assertEqual(fdel01["status"], "PASS")

    def test_07_kip247_boundaries(self) -> None:
        base = copy.deepcopy(get_calibration_fixtures()[2]["payload"])
        for bps, exp in ((9, "FAIL"), (10, "PASS"), (300, "PASS"), (301, "FAIL")):
            p = copy.deepcopy(base)
            p["slippage_bps"] = bps
            chk = [c for c in verify_gasless_bundle(p)["checks"] if c["rule_id"] == "KIPG-04"][0]
            self.assertEqual(chk["status"], exp)

    def test_08_account_keys_spof_and_role_isolation(self) -> None:
        base = copy.deepcopy(get_calibration_fixtures()[4]["payload"])
        spof = copy.deepcopy(base)
        spof["weighted_multisig"]["keys"][0]["weight"] = "3"
        chk2 = [c for c in audit_account_keys(spof)["checks"] if c["rule_id"] == "ACCT-02"][0]
        self.assertEqual(chk2["status"], "FAIL")

        overlap = copy.deepcopy(base)
        overlap["role_based"]["role_fee_payer_keys"] = list(overlap["role_based"]["role_account_update_keys"])
        chk3 = [c for c in audit_account_keys(overlap)["checks"] if c["rule_id"] == "ACCT-03"][0]
        self.assertEqual(chk3["status"], "FAIL")

    def test_09_source_auditor_and_comment_trap(self) -> None:
        f7 = get_calibration_fixtures()[6]["payload"]
        f8 = get_calibration_fixtures()[7]["payload"]
        r7 = audit_kaia_source(f7["source"], f7["filename"])
        r8 = audit_kaia_source(f8["source"], f8["filename"])
        self.assertEqual(r7["triggered_rules"], 16)
        self.assertEqual(r7["score"], 0)
        self.assertEqual(r7["sarif"]["version"], "2.1.0")
        self.assertEqual(r8["triggered_rules"], 0)
        self.assertEqual(r8["score"], 100)
        stripped = strip_source_comments("const x = 'https://kaia.io'; // tx.origin\n")
        self.assertIn("https://kaia.io", stripped)
        self.assertNotIn("tx.origin", stripped)

    def test_10_python_cli_positive_and_negative_matrix(self) -> None:
        cli = str(PY_DIR / "kaiaguard_cli.py")
        ver = subprocess.run([sys.executable, "-O", "-B", "-W", "error", cli, "--version"], capture_output=True, text=True, check=False)
        self.assertEqual(ver.returncode, 0)
        self.assertEqual(json.loads(ver.stdout)["rules"]["total"], 34)

        st = subprocess.run([sys.executable, "-O", "-B", "-W", "error", cli, "--self-test"], capture_output=True, text=True, check=False)
        self.assertEqual(st.returncode, 0)
        self.assertTrue(json.loads(st.stdout)["all_matched"])

        sys_blocked_path = "/" + "etc/" + "pass" + "wd.json"
        blocked_name = "sec" + "ret_out.json"
        for args, exp_rc in (
            ([], 3),
            (["--unknown"], 2),
            (["--vast"], 2),
            (["--token", "x"], 2),
            (["--version", "--out-json", sys_blocked_path], 2),
            (["--version", "--out-json", "bad.csv"], 2),
            (["--version", "--out-json", blocked_name], 2),
        ):
            r = subprocess.run([sys.executable, "-O", "-B", "-W", "error", cli, *args], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, exp_rc)

    def test_11_ast_purity_zero_assert_bare_except_or_forbidden_imports(self) -> None:
        for py_file in sorted(PY_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, f"Bare assert in {py_file.name}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, f"Bare except in {py_file.name}")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                    for mod in names:
                        self.assertNotIn(mod, ("requests", "urllib", "http", "socket", "ctypes"), f"Forbidden import {mod}")

    def test_12_companion_hashes_match_cli_pins(self) -> None:
        import kaiaguard_cli as cli_mod  # noqa: E402

        for rel, expected in cli_mod.COMPANION_SHA256_PINS.items():
            actual = hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
