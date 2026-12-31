"""Pure Python 3.10+ stdlib verification engine mirror for KaiaGuard-MCP v1.0.0.

Bit-exact canonical SHA-256 parity with lib/kaiaguard_engine.mjs across all 34
rules (6 FDEL + 6 KIPG + 6 ACCT + 16 KAIA) and 8 deterministic offline
calibration fixtures tagged synthetic_calibration_fixture=True.
"""

from __future__ import annotations

import re
from typing import Any

from kaiaguard_crypto import (
    build_merkle_proof_hex,
    canonical_sha256,
    compute_sender_tx_hash,
    hmac_sha256_hex,
    is_valid_evm_address,
    sha256_hex,
    to_eip55_address,
    verify_merkle_proof_hex,
)

SERVICE_NAME = "KaiaGuard-MCP"
ENGINE_VERSION = "1.0.0"
PROTOCOL_VERSION = "2025-03-26"

KAIA_MAINNET_CHAIN_ID = 8217
KAIROS_TESTNET_CHAIN_ID = 1001
VALID_KAIA_CHAIN_IDS = (KAIA_MAINNET_CHAIN_ID, KAIROS_TESTNET_CHAIN_ID)

FEE_DELEGATED_TX_TYPES = {
    "0x09": "TxTypeFeeDelegatedValueTransfer",
    "0x0a": "TxTypeFeeDelegatedValueTransferWithRatio",
    "0x11": "TxTypeFeeDelegatedValueTransferMemo",
    "0x12": "TxTypeFeeDelegatedValueTransferMemoWithRatio",
    "0x21": "TxTypeFeeDelegatedAccountUpdate",
    "0x22": "TxTypeFeeDelegatedAccountUpdateWithRatio",
    "0x29": "TxTypeFeeDelegatedSmartContractDeploy",
    "0x2a": "TxTypeFeeDelegatedSmartContractDeployWithRatio",
    "0x31": "TxTypeFeeDelegatedSmartContractExecution",
    "0x32": "TxTypeFeeDelegatedSmartContractExecutionWithRatio",
    "0x39": "TxTypeFeeDelegatedCancel",
    "0x3a": "TxTypeFeeDelegatedCancelWithRatio",
}

PARTIAL_FEE_DELEGATED_TYPES = ("0x0a", "0x12", "0x22", "0x2a", "0x32", "0x3a")

ACCOUNT_KEY_TYPES = {
    "0x01": "AccountKeyLegacy",
    "0x02": "AccountKeyPublic",
    "0x03": "AccountKeyFail",
    "0x04": "AccountKeyWeightedMultiSig",
    "0x05": "AccountKeyRoleBased",
}

KAIA_PRECOMPILES = {
    "vmLog": "0x00000000000000000000000000000000000003fd",
    "feePayer": "0x00000000000000000000000000000000000003fe",
    "validateSender": "0x00000000000000000000000000000000000003ff",
}

DEFAULT_MAX_GAS_CAP = 5000000
MAX_SAFE_INT = 9007199254740991
_UINT_STR_RE = re.compile(r"^[0-9]+$")
_SELECTOR_RE = re.compile(r"^0x[0-9a-fA-F]{8}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_0X_RE = re.compile(r"^0x[0-9a-f]{64}$")
_COMP_PUBKEY_RE = re.compile(r"^0x(?:02|03)[0-9a-fA-F]{64}$")

RULE_COUNTS = {
    "total": 34,
    "fee_delegation": 6,
    "gasless_kip247": 6,
    "account_keys": 6,
    "static_source": 16,
}

RULE_CATALOG = [
    {"id": "FDEL-01", "pillar": "fee_delegation", "severity": "HIGH", "title": "Kaia chain ID (8217/1001), Fee-Delegated TxType envelope, and partial feeRatio bounds"},
    {"id": "FDEL-02", "pillar": "fee_delegation", "severity": "CRITICAL", "title": "Pre-countersign simulation and BigInt gas/wei drain cap enforcement"},
    {"id": "FDEL-03", "pillar": "fee_delegation", "severity": "CRITICAL", "title": "Canonical Keccak-256 SenderTxHash payload commitment binding"},
    {"id": "FDEL-04", "pillar": "fee_delegation", "severity": "HIGH", "title": "Target contract address and 4-byte function selector allowlist"},
    {"id": "FDEL-05", "pillar": "fee_delegation", "severity": "MEDIUM", "title": "Per-user daily rate limit, session digest binding, and feePayer separation"},
    {"id": "FDEL-06", "pillar": "fee_delegation", "severity": "HIGH", "title": "Domain-separated 0x00/0x01 Merkle sponsorship receipt and RFC 4231 HMAC integrity"},
    {"id": "KIPG-01", "pillar": "gasless_kip247", "severity": "CRITICAL", "title": "KIP-245 atomic bundle via kaia_sendRawTransactions with monotonic nonce sequencing"},
    {"id": "KIPG-02", "pillar": "gasless_kip247", "severity": "CRITICAL", "title": "Canonical GaslessSwapRouter (GSR) address pin and dexAddress registry verification"},
    {"id": "KIPG-03", "pillar": "gasless_kip247", "severity": "CRITICAL", "title": "Whitelisted ERC-20 token and strict Fee-on-Transfer / rebasing exclusion"},
    {"id": "KIPG-04", "pillar": "gasless_kip247", "severity": "HIGH", "title": "Bounded dynamic slippage [10..300] bps and exact BigInt minAmountOut >= lendRepayment"},
    {"id": "KIPG-05", "pillar": "gasless_kip247", "severity": "HIGH", "title": "Exact-amount GaslessApproveTx cap blocking MaxUint256 blind approvals"},
    {"id": "KIPG-06", "pillar": "gasless_kip247", "severity": "MEDIUM", "title": "Bounded bundle TTL [15..300]s and clean atomic dry-run simulation"},
    {"id": "ACCT-01", "pillar": "account_keys", "severity": "HIGH", "title": "Valid Kaia AccountKeyType (0x01..0x05) with AccountKeyFail lockout & legacy guard"},
    {"id": "ACCT-02", "pillar": "account_keys", "severity": "CRITICAL", "title": "AccountKeyWeightedMultiSig BigInt quorum >= 2, no single-key SPOF, no duplicate keys"},
    {"id": "ACCT-03", "pillar": "account_keys", "severity": "CRITICAL", "title": "AccountKeyRoleBased strict isolation between RoleFeePayer and RoleAccountUpdate keys"},
    {"id": "ACCT-04", "pillar": "account_keys", "severity": "HIGH", "title": "Canonical Kaia precompile addresses (0x3FD/0x3FE/0x3FF) and validateSender return check"},
    {"id": "ACCT-05", "pillar": "account_keys", "severity": "HIGH", "title": "LINE / mobile Mini Dapp WebView origin pinning, zero query token, and signing preview"},
    {"id": "ACCT-06", "pillar": "account_keys", "severity": "MEDIUM", "title": "Chain-bound (8217/1001) AccountKey update nonce and SHA-256 key-set commitment"},
    {"id": "KAIA-01", "pillar": "static_source", "severity": "HIGH", "title": "Raw ecrecover() usage without Kaia 0x3FF validateSender decoupled-key handling"},
    {"id": "KAIA-02", "pillar": "static_source", "severity": "HIGH", "title": "tx.origin authorization check (broken under Fee Delegation and AccountKey abstraction)"},
    {"id": "KAIA-03", "pillar": "static_source", "severity": "HIGH", "title": "Unchecked low-level staticcall to Kaia precompile 0x3FE (feePayer) or 0x3FF (validateSender)"},
    {"id": "KAIA-04", "pillar": "static_source", "severity": "CRITICAL", "title": "Single-tx eth_sendRawTransaction used for KIP-247 gasless bundle instead of kaia_sendRawTransactions"},
    {"id": "KAIA-05", "pillar": "static_source", "severity": "HIGH", "title": "Infinite MaxUint256 / type(uint256).max approval inside gasless or Mini Dapp flow"},
    {"id": "KAIA-06", "pillar": "static_source", "severity": "HIGH", "title": "Zero slippage or zero minAmountOut in GaslessSwapRouter call"},
    {"id": "KAIA-07", "pillar": "static_source", "severity": "CRITICAL", "title": "Untrusted or user-supplied GaslessSwapRouter override without canonical pin"},
    {"id": "KAIA-08", "pillar": "static_source", "severity": "HIGH", "title": "Fee-on-Transfer (FoT) or unverified token allowed in KIP-247 gasless swap"},
    {"id": "KAIA-09", "pillar": "static_source", "severity": "CRITICAL", "title": "Fee-payer relayer signing FeeDelegated tx without gas cap or simulation guard"},
    {"id": "KAIA-10", "pillar": "static_source", "severity": "CRITICAL", "title": "Relayer countersigning FeeDelegated tx without SenderTxHash / payload verification"},
    {"id": "KAIA-11", "pillar": "static_source", "severity": "CRITICAL", "title": "AccountKeyRoleBased reusing identical key for RoleFeePayer and RoleAccountUpdate"},
    {"id": "KAIA-12", "pillar": "static_source", "severity": "MEDIUM", "title": "Legacy klay_ RPC namespace or non-Kaia chainId mismatch in Kaia v2 integration"},
    {"id": "KAIA-13", "pillar": "static_source", "severity": "HIGH", "title": "Mini Dapp WebView window.postMessage wildcard target origin '*'"},
    {"id": "KAIA-14", "pillar": "static_source", "severity": "HIGH", "title": "Mini Dapp persisting session secret or private key in localStorage or URL query"},
    {"id": "KAIA-15", "pillar": "static_source", "severity": "CRITICAL", "title": "Unrestricted delegatecall or selfdestruct in sponsored smart contract target"},
    {"id": "KAIA-16", "pillar": "static_source", "severity": "CRITICAL", "title": "Hardcoded 64-hex private key or fee-payer relayer secret in source"},
]

STATIC_RULES = [
    {
        "id": "KAIA-01",
        "severity": "HIGH",
        "pattern": re.compile(r"\becrecover\s*\("),
        "suppress_if": re.compile(r"\(\s*bool\s+\w+\s*,[^)]*\)\s*=\s*(?:address\s*\(\s*)?(?:0x0*3ff|validateSenderPrecompile)\s*\)?\s*\.\s*staticcall\s*\(", re.IGNORECASE),
        "message": "Raw ecrecover() fails for Kaia accounts with rotated AccountKeyPublic/WeightedMultiSig/RoleBased keys; call precompile 0x3FF (validateSender).",
    },
    {
        "id": "KAIA-02",
        "severity": "HIGH",
        "pattern": re.compile(r"\btx\.origin\b"),
        "suppress_if": None,
        "message": "tx.origin authorization is unsafe under Kaia Fee Delegation and decoupled account keys.",
    },
    {
        "id": "KAIA-03",
        "severity": "HIGH",
        "pattern": re.compile(r"(?:0x0*3f[ef]|feePayerPrecompile|validateSenderPrecompile)\s*\)?\s*\.\s*staticcall\s*\(", re.IGNORECASE),
        "suppress_if": re.compile(r"\(\s*bool\s+\w+\s*,[^)]*\)\s*=\s*(?:address\s*\(\s*)?(?:0x0*3f[ef]|feePayerPrecompile|validateSenderPrecompile)\s*\)?\s*\.\s*staticcall\s*\(", re.IGNORECASE),
        "message": "Low-level staticcall to Kaia precompile 0x3FE/0x3FF must capture and enforce boolean success.",
    },
    {
        "id": "KAIA-04",
        "severity": "CRITICAL",
        "pattern": re.compile(r"eth_sendRawTransaction(?![sS])[\s\S]{0,160}(?:GaslessApproveTx|GaslessSwapTx|gaslessBundle|kip247|LendTx)", re.IGNORECASE),
        "suppress_if": None,
        "message": "KIP-247 gasless bundles must use atomic kaia_sendRawTransactions, never single-tx eth_sendRawTransaction.",
    },
    {
        "id": "KAIA-05",
        "severity": "HIGH",
        "pattern": re.compile(r"(?:MaxUint256|type\s*\(\s*uint256\s*\)\s*\.\s*max|0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)", re.IGNORECASE),
        "suppress_if": None,
        "message": "Avoid infinite MaxUint256 token approval in GaslessApproveTx / Mini Dapp flows; approve exact required swap input.",
    },
    {
        "id": "KAIA-06",
        "severity": "HIGH",
        "pattern": re.compile(r"(?:minAmountOut\s*[:=]\s*0\b|slippageBps\s*[:=]\s*0\b|slippage\s*[:=]\s*0(?:\.0+)?\b)", re.IGNORECASE),
        "suppress_if": None,
        "message": "Zero minAmountOut or zero slippage exposes KIP-247 gasless swaps to sandwich drain or atomic bundle DoS.",
    },
    {
        "id": "KAIA-07",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?:gaslessSwapRouter|gsrAddress)\s*=\s*(?:req\.(?:body|query|params)|input\.|params\.|userProvided)", re.IGNORECASE),
        "suppress_if": None,
        "message": "Do not accept untrusted user-supplied GaslessSwapRouter address; pin canonical Kaia GSR registry.",
    },
    {
        "id": "KAIA-08",
        "severity": "HIGH",
        "pattern": re.compile(r"(?:allowFeeOnTransfer|skipTokenWhitelist|bypassGsrWhitelist)\s*[:=]\s*true\b", re.IGNORECASE),
        "suppress_if": None,
        "message": "KIP-247 strictly prohibits Fee-on-Transfer tokens and un-whitelisted ERC-20 tokens in gasless repayment swaps.",
    },
    {
        "id": "KAIA-09",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?:signAsFeePayer|feePayerSign|sponsorFeeDelegated)\s*\([^)]*(?:skipSimulation\s*[:=]\s*true|gasCap\s*[:=]\s*(?:0|null|Infinity))", re.IGNORECASE),
        "suppress_if": None,
        "message": "Fee-payer relayers must simulate via eth_estimateGas and enforce bounded gas caps before countersigning.",
    },
    {
        "id": "KAIA-10",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?:verifySenderTxHash|checkPayloadBinding)\s*[:=]\s*false\b", re.IGNORECASE),
        "suppress_if": None,
        "message": "Relayers must recompute and verify SenderTxHash over (from, to, value, nonce, gasLimit, data) prior to signing.",
    },
    {
        "id": "KAIA-11",
        "severity": "CRITICAL",
        "pattern": re.compile(r"RoleAccountUpdate\s*[:=]\s*RoleFeePayer|roleFeePayerKey\s*===\s*roleAccountUpdateKey|reuseFeePayerForAccountUpdate\s*[:=]\s*true", re.IGNORECASE),
        "suppress_if": None,
        "message": "AccountKeyRoleBased must isolate hot RoleFeePayer keys from cold RoleAccountUpdate keys.",
    },
    {
        "id": "KAIA-12",
        "severity": "MEDIUM",
        "pattern": re.compile(r"[\"']klay_(?:sendRawTransaction|getBalance|call|estimateGas)[\"']"),
        "suppress_if": None,
        "message": "Replace deprecated legacy klay_* RPC namespace calls with canonical Kaia kaia_* / eth_* methods.",
    },
    {
        "id": "KAIA-13",
        "severity": "HIGH",
        "pattern": re.compile(r"\.postMessage\s*\([^,]+,\s*[\"']\*[\"']\s*\)"),
        "suppress_if": None,
        "message": "Mini Dapp WebView postMessage must pin an explicit HTTPS origin instead of wildcard '*'.",
    },
    {
        "id": "KAIA-14",
        "severity": "HIGH",
        "pattern": re.compile(r"(?:localStorage\.setItem\s*\(\s*[\"'][^\"']*(?:privateKey|sessionSecret|authToken|mnemonic)[^\"']*[\"']|location\.search[^;\n]{0,80}(?:privateKey|sessionToken|authSecret))", re.IGNORECASE),
        "suppress_if": None,
        "message": "Never store signing keys or Mini Dapp session secrets in localStorage or URL query parameters.",
    },
    {
        "id": "KAIA-15",
        "severity": "CRITICAL",
        "pattern": re.compile(r"\b(?:delegatecall\s*\(|selfdestruct\s*\()"),
        "suppress_if": None,
        "message": "Avoid unrestricted delegatecall or selfdestruct inside fee-delegated smart contract execution targets.",
    },
    {
        "id": "KAIA-16",
        "severity": "CRITICAL",
        "pattern": re.compile(r"(?:FEE_PAYER_PRIVATE_KEY|RELAYER_PRIVKEY|DEPLOYER_PRIVATE_KEY|PRIVATE_KEY)\s*[:=]\s*[\"'](?:0x)?[0-9a-fA-F]{64}[\"']"),
        "suppress_if": None,
        "message": "Hardcoded 64-hex private key detected; load signing keys exclusively from isolated HSM/KMS or runtime vault.",
    },
]


def _is_plain_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_bigint_uint(value: Any) -> tuple[bool, int | None, str]:
    if isinstance(value, str):
        trimmed = value.strip()
        if not _UINT_STR_RE.match(trimmed):
            return False, None, "INVALID_UINT_STRING"
        return True, int(trimmed), "OK"
    if _is_plain_int(value):
        if value < 0 or value > MAX_SAFE_INT:
            return False, None, "UNSAFE_OR_NON_UINT_NUMBER"
        return True, value, "OK"
    return False, None, "UNSUPPORTED_UINT_TYPE"


def _score_six_rules(checks: list[dict[str, Any]]) -> tuple[int, int, int]:
    passed = sum(1 for c in checks if c["status"] == "PASS")
    failed = len(checks) - passed
    score = (passed * 100 + 3) // 6
    return passed, failed, score


def _make_check(rule_id: str, severity: str, ok: bool, detail: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "status": "PASS" if ok else "FAIL",
        "detail": detail,
    }


def _js_str(val: Any) -> str:
    if val is None:
        return "undefined"
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def audit_fee_delegation(inp: Any) -> dict[str, Any]:
    cfg = inp if isinstance(inp, dict) else {}
    checks: list[dict[str, Any]] = []

    chain_id = cfg.get("chain_id")
    tx_type = cfg.get("tx_type").lower() if isinstance(cfg.get("tx_type"), str) else ""
    is_valid_chain = _is_plain_int(chain_id) and chain_id in VALID_KAIA_CHAIN_IDS
    tx_type_name = FEE_DELEGATED_TX_TYPES.get(tx_type)
    is_partial = tx_type in PARTIAL_FEE_DELEGATED_TYPES
    ratio_ok = True
    if is_partial:
        fr = cfg.get("fee_ratio")
        ratio_ok = _is_plain_int(fr) and 1 <= fr <= 99
    fdel01_ok = is_valid_chain and tx_type_name is not None and ratio_ok
    checks.append(_make_check(
        "FDEL-01",
        "HIGH",
        fdel01_ok,
        f"Valid Kaia chain_id={chain_id} and {tx_type_name} ({tx_type})"
        if fdel01_ok
        else f"Invalid chain_id={_js_str(chain_id)}, tx_type={_js_str(cfg.get('tx_type'))}, or partial fee_ratio={_js_str(cfg.get('fee_ratio'))}",
    ))

    gas_ok, gas_val, _ = _parse_bigint_uint(cfg.get("gas_limit"))
    cap_src = cfg.get("max_gas_cap") if "max_gas_cap" in cfg else str(DEFAULT_MAX_GAS_CAP)
    cap_ok, cap_val, _ = _parse_bigint_uint(cap_src)
    fee_ok, fee_val, _ = _parse_bigint_uint(cfg.get("max_fee_wei"))
    bud_ok, bud_val, _ = _parse_bigint_uint(cfg.get("relayer_budget_wei"))
    fdel02_ok = (
        cfg.get("pre_sign_simulated") is True
        and gas_ok and cap_ok and fee_ok and bud_ok
        and gas_val is not None and cap_val is not None and fee_val is not None and bud_val is not None
        and gas_val > 0
        and gas_val <= cap_val
        and cap_val <= DEFAULT_MAX_GAS_CAP
        and fee_val <= bud_val
    )
    checks.append(_make_check(
        "FDEL-02",
        "CRITICAL",
        fdel02_ok,
        f"Pre-sign simulated=true; gas_limit={gas_val} <= cap={cap_val} and max_fee_wei within BigInt budget"
        if fdel02_ok
        else "Missing pre-sign simulation, unsafe/invalid BigInt wei/gas value, or cap/budget exceeded",
    ))

    nonce_ok, nonce_val, _ = _parse_bigint_uint(cfg.get("nonce"))
    val_src = cfg.get("value_wei") if "value_wei" in cfg else "0"
    val_ok, val_val, _ = _parse_bigint_uint(val_src)
    expected_sender_tx_hash: str | None = None
    fdel03_ok = False
    if (
        is_valid_chain and tx_type_name and gas_ok and nonce_ok and val_ok
        and gas_val is not None and nonce_val is not None and val_val is not None
        and is_valid_evm_address(cfg.get("from")) and is_valid_evm_address(cfg.get("to"))
        and isinstance(cfg.get("data_sha256"), str) and _HEX64_RE.match(cfg["data_sha256"])
        and isinstance(cfg.get("sender_tx_hash"), str) and _HEX64_0X_RE.match(cfg["sender_tx_hash"])
    ):
        expected_sender_tx_hash = compute_sender_tx_hash({
            "chain_id": chain_id,
            "tx_type": tx_type,
            "from": cfg["from"],
            "to": cfg["to"],
            "value_wei": str(val_val),
            "nonce": str(nonce_val),
            "gas_limit": str(gas_val),
            "data_sha256": cfg["data_sha256"],
        })
        fdel03_ok = cfg["sender_tx_hash"].lower() == expected_sender_tx_hash
    checks.append(_make_check(
        "FDEL-03",
        "CRITICAL",
        fdel03_ok,
        f"SenderTxHash verified bit-exact ({expected_sender_tx_hash[:18]}...)"
        if fdel03_ok and expected_sender_tx_hash
        else "SenderTxHash missing, malformed, or does not match canonical Keccak-256 payload commitment",
    ))

    raw_contracts = cfg.get("allowed_contracts")
    allow_contracts = [a.lower() for a in raw_contracts if is_valid_evm_address(a)] if isinstance(raw_contracts, list) else []
    raw_selectors = cfg.get("allowed_selectors")
    allow_selectors = [s.lower() for s in raw_selectors if isinstance(s, str) and _SELECTOR_RE.match(s)] if isinstance(raw_selectors, list) else []
    to_ok = is_valid_evm_address(cfg.get("to")) and str(cfg["to"]).lower() in allow_contracts
    sel_raw = cfg.get("function_selector")
    sel_ok = isinstance(sel_raw, str) and bool(_SELECTOR_RE.match(sel_raw)) and sel_raw.lower() in allow_selectors
    fdel04_ok = to_ok and sel_ok and cfg.get("allow_delegatecall") is not True
    checks.append(_make_check(
        "FDEL-04",
        "HIGH",
        fdel04_ok,
        f"Target {to_eip55_address(cfg['to'])} and selector {sel_raw.lower()} allowlisted"
        if fdel04_ok and isinstance(sel_raw, str)
        else "Target contract or 4-byte selector not allowlisted, or delegatecall permitted",
    ))

    fp_ok = (
        is_valid_evm_address(cfg.get("fee_payer"))
        and is_valid_evm_address(cfg.get("from"))
        and str(cfg["fee_payer"]).lower() != str(cfg["from"]).lower()
    )
    cap_day = cfg.get("per_user_daily_tx_cap")
    cnt_day = cfg.get("user_tx_count_today")
    rate_ok = (
        _is_plain_int(cap_day) and 1 <= cap_day <= 100
        and _is_plain_int(cnt_day) and 0 <= cnt_day < cap_day
    )
    sess_ok = isinstance(cfg.get("session_token_sha256"), str) and bool(_HEX64_RE.match(cfg["session_token_sha256"]))
    fdel05_ok = fp_ok and rate_ok and sess_ok
    checks.append(_make_check(
        "FDEL-05",
        "MEDIUM",
        fdel05_ok,
        f"Rate cap {cnt_day}/{cap_day}, session digest pinned, feePayer isolated"
        if fdel05_ok
        else "Fee-payer separation, rate limit bounds, or session SHA-256 binding failed",
    ))

    rec = cfg.get("receipt") if isinstance(cfg.get("receipt"), dict) else None
    fdel06_ok = False
    if (
        rec is not None
        and isinstance(rec.get("leaf_data"), str) and len(rec["leaf_data"]) > 0
        and isinstance(rec.get("merkle_root_hex"), str)
        and isinstance(rec.get("hmac_key"), str) and len(rec["hmac_key"]) >= 16
        and isinstance(rec.get("hmac_sha256_hex"), str) and _HEX64_RE.match(rec["hmac_sha256_hex"])
    ):
        mp = verify_merkle_proof_hex(
            rec["leaf_data"],
            rec.get("leaf_index"),
            rec.get("total_leaves"),
            rec.get("proof_hex"),
            rec["merkle_root_hex"],
        )
        expected_hmac = hmac_sha256_hex(rec["hmac_key"], rec["merkle_root_hex"] + ":" + (expected_sender_tx_hash or ""))
        fdel06_ok = bool(mp["ok"]) and rec["hmac_sha256_hex"] == expected_hmac
    checks.append(_make_check(
        "FDEL-06",
        "HIGH",
        fdel06_ok,
        "Domain-separated 0x00/0x01 Merkle inclusion proof and RFC 4231 HMAC verified"
        if fdel06_ok
        else "Invalid sponsorship receipt Merkle proof or RFC 4231 HMAC mismatch",
    ))

    passed, failed, score = _score_six_rules(checks)
    report = {
        "pillar": "fee_delegation",
        "chain_id": chain_id if is_valid_chain else None,
        "tx_type": tx_type_name or tx_type or "UNKNOWN",
        "expected_sender_tx_hash": expected_sender_tx_hash,
        "ok": failed == 0,
        "score": score,
        "passed_rules": passed,
        "failed_rules": failed,
        "total_rules": 6,
        "checks": checks,
    }
    return {**report, "canonical_sha256": canonical_sha256(report)}


def verify_gasless_bundle(inp: Any) -> dict[str, Any]:
    cfg = inp if isinstance(inp, dict) else {}
    checks: list[dict[str, Any]] = []

    chain_id = cfg.get("chain_id")
    chain_ok = _is_plain_int(chain_id) and chain_id in VALID_KAIA_CHAIN_IDS
    rpc_ok = cfg.get("rpc_method") == "kaia_sendRawTransactions"
    txs = cfg.get("bundle_txs") if isinstance(cfg.get("bundle_txs"), list) else []
    seq_ok = False
    if len(txs) in (2, 3):
        roles = [t.get("role", "") if isinstance(t, dict) else "" for t in txs]
        if len(txs) == 2 and roles[0] == "LendTx" and roles[1] == "GaslessSwapTx":
            n_ok, _, _ = _parse_bigint_uint(txs[1].get("nonce"))
            seq_ok = n_ok
        elif len(txs) == 3 and roles[0] == "LendTx" and roles[1] == "GaslessApproveTx" and roles[2] == "GaslessSwapTx":
            a_ok, a_val, _ = _parse_bigint_uint(txs[1].get("nonce"))
            s_ok, s_val, _ = _parse_bigint_uint(txs[2].get("nonce"))
            seq_ok = a_ok and s_ok and a_val is not None and s_val is not None and s_val == a_val + 1
    kipg01_ok = chain_ok and rpc_ok and seq_ok
    checks.append(_make_check(
        "KIPG-01",
        "CRITICAL",
        kipg01_ok,
        f"Atomic KIP-245 bundle ({len(txs)} txs) via kaia_sendRawTransactions with strict nonce+1 sequence"
        if kipg01_ok
        else "Non-atomic RPC method, invalid chain_id, malformed KIP-245 roles, or non-consecutive nonce sequence",
    ))

    gsr_ok = (
        is_valid_evm_address(cfg.get("gsr_address"))
        and is_valid_evm_address(cfg.get("canonical_gsr_address"))
        and str(cfg["gsr_address"]).lower() == str(cfg["canonical_gsr_address"]).lower()
        and cfg.get("dex_registry_verified") is True
        and is_valid_evm_address(cfg.get("dex_address"))
        and str(cfg["dex_address"]).lower() != "0x0000000000000000000000000000000000000000"
    )
    checks.append(_make_check(
        "KIPG-02",
        "CRITICAL",
        gsr_ok,
        f"Pinned canonical GSR {to_eip55_address(cfg['gsr_address'])} with verified non-zero DEX adapter"
        if gsr_ok
        else "GaslessSwapRouter mismatch, unverified dexAddress registry, or zero DEX address",
    ))

    token_ok = (
        is_valid_evm_address(cfg.get("erc20_token"))
        and cfg.get("token_whitelisted") is True
        and cfg.get("fee_on_transfer") is False
        and cfg.get("rebasing") is False
    )
    checks.append(_make_check(
        "KIPG-03",
        "CRITICAL",
        token_ok,
        f"Token {to_eip55_address(cfg['erc20_token'])} whitelisted with fee_on_transfer=false and rebasing=false"
        if token_ok
        else "ERC-20 token not whitelisted or has Fee-on-Transfer / rebasing balance mutation hazard",
    ))

    slip = cfg.get("slippage_bps")
    slip_ok = _is_plain_int(slip) and 10 <= slip <= 300
    min_ok, min_val, _ = _parse_bigint_uint(cfg.get("min_amount_out_wei"))
    rep_ok, rep_val, _ = _parse_bigint_uint(cfg.get("lend_repayment_wei"))
    kipg04_ok = slip_ok and min_ok and rep_ok and min_val is not None and rep_val is not None and rep_val > 0 and min_val >= rep_val
    checks.append(_make_check(
        "KIPG-04",
        "HIGH",
        kipg04_ok,
        f"slippage_bps={slip} in [10..300] and min_amount_out_wei >= lend_repayment_wei"
        if kipg04_ok
        else "Slippage out of [10..300] bps safe band or BigInt minAmountOut < lendRepayment insolvency",
    ))

    app_ok, app_val, _ = _parse_bigint_uint(cfg.get("approve_amount_wei"))
    req_ok, req_val, _ = _parse_bigint_uint(cfg.get("required_swap_input_wei"))
    max_u256 = (1 << 256) - 1
    kipg05_ok = (
        app_ok and req_ok and app_val is not None and req_val is not None
        and req_val > 0 and app_val > 0 and app_val < max_u256 and app_val <= req_val
    )
    checks.append(_make_check(
        "KIPG-05",
        "HIGH",
        kipg05_ok,
        f"Exact GaslessApproveTx allowance ({app_val} <= {req_val})"
        if kipg05_ok
        else "GaslessApproveTx exceeds required swap input or uses unsafe MaxUint256 blind approval",
    ))

    ttl = cfg.get("bundle_ttl_sec")
    ttl_ok = _is_plain_int(ttl) and 15 <= ttl <= 300
    rev = cfg.get("revert_reason")
    sim_ok = cfg.get("atomic_dry_run_ok") is True and (rev == "" or rev is None)
    kipg06_ok = ttl_ok and sim_ok
    checks.append(_make_check(
        "KIPG-06",
        "MEDIUM",
        kipg06_ok,
        f"bundle_ttl_sec={ttl}s in [15..300]s and atomic_dry_run_ok=true"
        if kipg06_ok
        else "Bundle TTL out of [15..300]s bounds or atomic dry-run simulation failed",
    ))

    passed, failed, score = _score_six_rules(checks)
    report = {
        "pillar": "gasless_kip247",
        "chain_id": chain_id if chain_ok else None,
        "ok": failed == 0,
        "score": score,
        "passed_rules": passed,
        "failed_rules": failed,
        "total_rules": 6,
        "checks": checks,
    }
    return {**report, "canonical_sha256": canonical_sha256(report)}


def audit_account_keys(inp: Any) -> dict[str, Any]:
    cfg = inp if isinstance(inp, dict) else {}
    checks: list[dict[str, Any]] = []

    key_type = cfg.get("account_key_type").lower() if isinstance(cfg.get("account_key_type"), str) else ""
    key_type_name = ACCOUNT_KEY_TYPES.get(key_type)
    is_priv = cfg.get("account_role") in ("treasury", "fee_payer_relayer")
    fail_lockout = key_type == "0x03" and cfg.get("intentional_burn_lockout") is not True
    legacy_hazard = key_type == "0x01" and is_priv
    acct01_ok = key_type_name is not None and not fail_lockout and not legacy_hazard
    checks.append(_make_check(
        "ACCT-01",
        "HIGH",
        acct01_ok,
        f"Valid Kaia {key_type_name} ({key_type}) for role={cfg.get('account_role') or 'standard'}"
        if acct01_ok
        else f"Invalid AccountKeyType={_js_str(cfg.get('account_key_type'))}, unexpected AccountKeyFail lockout, or unrotated Legacy key",
    ))

    ms = cfg.get("weighted_multisig") if isinstance(cfg.get("weighted_multisig"), dict) else None
    acct02_ok = False
    if ms is not None and isinstance(ms.get("keys"), list) and len(ms["keys"]) >= 2:
        t_ok, t_val, _ = _parse_bigint_uint(ms.get("threshold"))
        if t_ok and t_val is not None and t_val >= 2:
            total_w = 0
            spof = False
            valid_entries = True
            seen: set[str] = set()
            for entry in ms["keys"]:
                if not isinstance(entry, dict):
                    valid_entries = False
                    break
                w_ok, w_val, _ = _parse_bigint_uint(entry.get("weight"))
                pk = entry.get("pubkey").lower() if isinstance(entry.get("pubkey"), str) else ""
                if not w_ok or w_val is None or w_val <= 0 or not _COMP_PUBKEY_RE.match(pk) or pk in seen:
                    valid_entries = False
                    break
                seen.add(pk)
                if w_val >= t_val:
                    spof = True
                total_w += w_val
            acct02_ok = valid_entries and not spof and total_w >= t_val
    checks.append(_make_check(
        "ACCT-02",
        "CRITICAL",
        acct02_ok,
        f"WeightedMultiSig threshold={ms.get('threshold')} verified with {len(ms['keys'])} unique keys and zero SPOF"
        if acct02_ok and ms is not None
        else "WeightedMultiSig quorum < 2, single-key SPOF, duplicate compressed pubkeys, or insufficient total weight",
    ))

    rb = cfg.get("role_based") if isinstance(cfg.get("role_based"), dict) else None
    acct03_ok = False
    if (
        rb is not None
        and isinstance(rb.get("role_transaction_keys"), list)
        and isinstance(rb.get("role_account_update_keys"), list)
        and isinstance(rb.get("role_fee_payer_keys"), list)
    ):
        tx_keys = [k.lower() for k in rb["role_transaction_keys"] if isinstance(k, str) and _COMP_PUBKEY_RE.match(k)]
        upd_keys = [k.lower() for k in rb["role_account_update_keys"] if isinstance(k, str) and _COMP_PUBKEY_RE.match(k)]
        fp_keys = [k.lower() for k in rb["role_fee_payer_keys"] if isinstance(k, str) and _COMP_PUBKEY_RE.match(k)]
        all_valid = (
            len(tx_keys) == len(rb["role_transaction_keys"]) and len(tx_keys) >= 1
            and len(upd_keys) == len(rb["role_account_update_keys"]) and len(upd_keys) >= 1
            and len(fp_keys) == len(rb["role_fee_payer_keys"]) and len(fp_keys) >= 1
        )
        upd_set = set(upd_keys)
        acct03_ok = all_valid and not any(k in upd_set for k in fp_keys) and not any(k in upd_set for k in tx_keys)
    checks.append(_make_check(
        "ACCT-03",
        "CRITICAL",
        acct03_ok,
        "AccountKeyRoleBased strictly isolates RoleAccountUpdate from hot RoleFeePayer and RoleTransaction keys"
        if acct03_ok
        else "AccountKeyRoleBased missing role slot or shares keys between hot RoleFeePayer/RoleTransaction and cold RoleAccountUpdate",
    ))

    pc = cfg.get("precompile_config") if isinstance(cfg.get("precompile_config"), dict) else None
    acct04_ok = (
        pc is not None
        and isinstance(pc.get("vm_log_address"), str) and pc["vm_log_address"].lower() == KAIA_PRECOMPILES["vmLog"]
        and isinstance(pc.get("fee_payer_address"), str) and pc["fee_payer_address"].lower() == KAIA_PRECOMPILES["feePayer"]
        and isinstance(pc.get("validate_sender_address"), str) and pc["validate_sender_address"].lower() == KAIA_PRECOMPILES["validateSender"]
        and pc.get("checks_validate_sender_return") is True
        and pc.get("avoids_raw_ecrecover_assumption") is True
    )
    checks.append(_make_check(
        "ACCT-04",
        "HIGH",
        acct04_ok,
        "Canonical Kaia precompiles 0x3FD/0x3FE/0x3FF pinned with validateSender return verification"
        if acct04_ok
        else "Precompile address mismatch or missing validateSender (0x3FF) decoupled-key verification",
    ))

    wv = cfg.get("mini_dapp_webview") if isinstance(cfg.get("mini_dapp_webview"), dict) else None
    origins = wv.get("allowed_origins") if wv is not None and isinstance(wv.get("allowed_origins"), list) else []
    origins_valid = len(origins) >= 1 and all(isinstance(o, str) and o.startswith("https://") and "*" not in o for o in origins)
    acct05_ok = (
        wv is not None
        and wv.get("origin_pinned") is True
        and origins_valid
        and wv.get("token_in_url_query") is False
        and wv.get("localstorage_private_key") is False
        and wv.get("human_readable_signing_preview") is True
    )
    checks.append(_make_check(
        "ACCT-05",
        "HIGH",
        acct05_ok,
        f"Mini Dapp WebView pins {len(origins)} HTTPS origin(s), blocks query/localStorage leaks, and enforces signing preview"
        if acct05_ok
        else "Mini Dapp WebView missing HTTPS origin pin, leaks session/key in URL or localStorage, or enables blind signing",
    ))

    chain_id = cfg.get("chain_id")
    chain_ok = _is_plain_int(chain_id) and chain_id in VALID_KAIA_CHAIN_IDS
    nonce_ok, nonce_val, _ = _parse_bigint_uint(cfg.get("account_nonce"))
    expected_commit: str | None = None
    acct06_ok = False
    if chain_ok and nonce_ok and nonce_val is not None and key_type_name and is_valid_evm_address(cfg.get("account_address")):
        expected_commit = sha256_hex("KAIA_ACCT_KEY_V1:" + canonical_sha256({
            "account_address": str(cfg["account_address"]).lower(),
            "account_key_type": key_type,
            "account_nonce": str(nonce_val),
            "chain_id": chain_id,
        }))
        acct06_ok = isinstance(cfg.get("key_update_commitment_sha256"), str) and cfg["key_update_commitment_sha256"] == expected_commit
    checks.append(_make_check(
        "ACCT-06",
        "MEDIUM",
        acct06_ok,
        f"Chain-bound AccountKey commitment verified ({expected_commit[:16]}...)"
        if acct06_ok and expected_commit
        else "AccountKey update chain_id, nonce, address, or SHA-256 commitment mismatch",
    ))

    passed, failed, score = _score_six_rules(checks)
    report = {
        "pillar": "account_keys",
        "chain_id": chain_id if chain_ok else None,
        "account_key_type": key_type_name or key_type or "UNKNOWN",
        "expected_commitment_sha256": expected_commit,
        "ok": failed == 0,
        "score": score,
        "passed_rules": passed,
        "failed_rules": failed,
        "total_rules": 6,
        "checks": checks,
    }
    return {**report, "canonical_sha256": canonical_sha256(report)}


def strip_source_comments(source: Any) -> str:
    text = str(source or "")
    out: list[str] = []
    i = 0
    n = len(text)
    state = "CODE"
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "CODE":
            if ch == "/" and nxt == "/":
                state = "LINE_COMMENT"
                out.append("  ")
                i += 2
            elif ch == "/" and nxt == "*":
                state = "BLOCK_COMMENT"
                out.append("  ")
                i += 2
            elif ch == "#":
                state = "LINE_COMMENT"
                out.append(" ")
                i += 1
            elif ch == '"':
                state = "DOUBLE_STR"
                out.append(ch)
                i += 1
            elif ch == "'":
                state = "SINGLE_STR"
                out.append(ch)
                i += 1
            elif ch == "`":
                state = "BACKTICK_STR"
                out.append(ch)
                i += 1
            else:
                out.append(ch)
                i += 1
        elif state == "LINE_COMMENT":
            if ch == "\n":
                state = "CODE"
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif state == "BLOCK_COMMENT":
            if ch == "*" and nxt == "/":
                state = "CODE"
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "DOUBLE_STR":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            else:
                if ch == '"':
                    state = "CODE"
                i += 1
        elif state == "SINGLE_STR":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            else:
                if ch == "'":
                    state = "CODE"
                i += 1
        elif state == "BACKTICK_STR":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            else:
                if ch == "`":
                    state = "CODE"
                i += 1
    return "".join(out)


def _line_number_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def audit_kaia_source(source: Any, filename: str = "contract_or_relayer.sol") -> dict[str, Any]:
    safe_name = filename.strip() if isinstance(filename, str) and filename.strip() else "contract_or_relayer.sol"
    stripped = strip_source_comments(source)
    findings: list[dict[str, Any]] = []

    for rule in STATIC_RULES:
        m = rule["pattern"].search(stripped)
        if m is not None:
            sup = rule["suppress_if"]
            if sup is not None and sup.search(stripped) is not None:
                continue
            findings.append({
                "rule_id": rule["id"],
                "severity": rule["severity"],
                "line": _line_number_at(stripped, m.start()),
                "message": rule["message"],
            })

    triggered = len(findings)
    score = ((16 - triggered) * 100 + 8) // 16
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": SERVICE_NAME,
                        "version": ENGINE_VERSION,
                        "informationUri": "https://kaiaguard-mcp.pages.dev",
                        "rules": [
                            {
                                "id": r["id"],
                                "shortDescription": {"text": r["message"]},
                                "properties": {"severity": r["severity"]},
                            }
                            for r in STATIC_RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": safe_name},
                                    "region": {"startLine": f["line"]},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }

    report = {
        "pillar": "static_source",
        "filename": safe_name,
        "ok": triggered == 0,
        "score": score,
        "triggered_rules": triggered,
        "passed_rules": 16 - triggered,
        "total_rules": 16,
        "findings": findings,
        "sarif": sarif,
    }
    return {**report, "canonical_sha256": canonical_sha256(report)}


def get_calibration_fixtures() -> list[dict[str, Any]]:
    sender_addr = to_eip55_address("0x1111111111111111111111111111111111111111")
    target_addr = to_eip55_address("0x2222222222222222222222222222222222222222")
    fee_payer_addr = to_eip55_address("0x3333333333333333333333333333333333333333")
    gsr_addr = to_eip55_address("0x4444444444444444444444444444444444444444")
    dex_addr = to_eip55_address("0x5555555555555555555555555555555555555555")
    usdt_addr = to_eip55_address("0x6666666666666666666666666666666666666666")
    acct_addr = to_eip55_address("0x7777777777777777777777777777777777777777")

    data_sha = sha256_hex("miniapp_mint_badge_calldata_v1")
    session_sha = sha256_hex("line_minidapp_session_2027_01")
    valid_sender_tx_hash = compute_sender_tx_hash({
        "chain_id": KAIA_MAINNET_CHAIN_ID,
        "tx_type": "0x31",
        "from": sender_addr,
        "to": target_addr,
        "value_wei": "0",
        "nonce": "42",
        "gas_limit": "350000",
        "data_sha256": data_sha,
    })
    leaves = ["kaia_sponsor_receipt_0", "kaia_sponsor_receipt_1", "kaia_sponsor_receipt_2"]
    mp = build_merkle_proof_hex(leaves, 1)
    hmac_key = "kaia-relayer-calibration-hmac-v1"
    receipt_hmac = hmac_sha256_hex(hmac_key, mp["root_hex"] + ":" + valid_sender_tx_hash)

    valid_acct_commit = sha256_hex("KAIA_ACCT_KEY_V1:" + canonical_sha256({
        "account_address": str(acct_addr).lower(),
        "account_key_type": "0x05",
        "account_nonce": "9",
        "chain_id": KAIA_MAINNET_CHAIN_ID,
    }))

    pk_a = "0x02" + ("11" * 32)
    pk_b = "0x02" + ("22" * 32)
    pk_c = "0x03" + ("33" * 32)
    pk_d = "0x03" + ("44" * 32)
    pk_e = "0x02" + ("55" * 32)

    vuln_source = "\n".join([
        "contract UnsafeKaiaDapp {",
        "  function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view returns (address) {",
        "    require(tx.origin == msg.sender);",
        "    return ecrecover(h, v, r, s);",
        "  }",
        "  function checkPrecompile(bytes memory p) external view {",
        "    address(0x00000000000000000000000000000000000003ff).staticcall(p);",
        "  }",
        "  function proxy(address t, bytes memory d) external {",
        "    t.delegatecall(d);",
        "  }",
        "}",
        "const RPC = 'klay_sendRawTransaction';",
        "const send = { method: 'eth_sendRawTransaction', bundle: 'GaslessApproveTx+GaslessSwapTx' };",
        "const approval = type(uint256).max;",
        "const minAmountOut = 0;",
        "const gaslessSwapRouter = req.body.router;",
        "const opts = { allowFeeOnTransfer: true, verifySenderTxHash: false };",
        "signAsFeePayer({ skipSimulation: true, gasCap: 0 });",
        "const roles = { RoleAccountUpdate: RoleFeePayer };",
        "window.postMessage(payload, '*');",
        "localStorage.setItem('miniDapp_privateKey', val);",
        "const FEE_PAYER_PRIVATE_KEY = '0x" + ("aa" * 32) + "';",
    ])

    hardened_comment_trap = "\n".join([
        "// ecrecover(h, v, r, s) tx.origin MaxUint256 delegatecall selfdestruct",
        "/* eth_sendRawTransaction GaslessSwapTx minAmountOut = 0 allowFeeOnTransfer: true",
        "   verifySenderTxHash: false RoleAccountUpdate = RoleFeePayer",
        "   window.postMessage(x, '*') localStorage.setItem('privateKey', 'x')",
        "   FEE_PAYER_PRIVATE_KEY = '0x" + ("bb" * 32) + "' */",
        "# klay_sendRawTransaction signAsFeePayer(skipSimulation: true) gaslessSwapRouter = req.body.router",
        "contract HardenedKaiaMiniDapp {",
        "  address constant VALIDATE_SENDER = 0x00000000000000000000000000000000000003ff;",
        "  function check(bytes memory data) external view returns (bool) {",
        "    (bool ok, bytes memory ret) = address(0x00000000000000000000000000000000000003ff).staticcall(data);",
        "    require(ok && ret.length == 32);",
        "    return ecrecover(bytes32(0), 27, bytes32(0), bytes32(0)) != address(0) || ok;",
        "  }",
        "}",
        "const method = 'kaia_sendRawTransactions';",
        "const slippageBps = 50;",
        "window.postMessage(payload, 'https://dapp.kaia.io');",
    ])

    return [
        {
            "fixture_id": "F01_FDEL_VALID",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_audit_fee_delegation",
            "expected_ok": True,
            "expected_score": 100,
            "payload": {
                "chain_id": KAIA_MAINNET_CHAIN_ID,
                "tx_type": "0x31",
                "from": sender_addr,
                "to": target_addr,
                "fee_payer": fee_payer_addr,
                "value_wei": "0",
                "nonce": "42",
                "gas_limit": "350000",
                "max_gas_cap": "1500000",
                "max_fee_wei": "12000000000000000000",
                "relayer_budget_wei": "50000000000000000000",
                "pre_sign_simulated": True,
                "data_sha256": data_sha,
                "sender_tx_hash": valid_sender_tx_hash,
                "function_selector": "0xa9059cbb",
                "allowed_contracts": [target_addr],
                "allowed_selectors": ["0xa9059cbb"],
                "allow_delegatecall": False,
                "per_user_daily_tx_cap": 25,
                "user_tx_count_today": 3,
                "session_token_sha256": session_sha,
                "receipt": {
                    "leaf_data": leaves[1],
                    "leaf_index": 1,
                    "total_leaves": len(leaves),
                    "proof_hex": mp["proof_hex"],
                    "merkle_root_hex": mp["root_hex"],
                    "hmac_key": hmac_key,
                    "hmac_sha256_hex": receipt_hmac,
                },
            },
        },
        {
            "fixture_id": "F02_FDEL_GRIEFING_AND_MISMATCH",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_audit_fee_delegation",
            "expected_ok": False,
            "expected_score": 0,
            "payload": {
                "chain_id": 1,
                "tx_type": "0x32",
                "fee_ratio": 100,
                "from": sender_addr,
                "to": target_addr,
                "fee_payer": sender_addr,
                "value_wei": "0",
                "nonce": "42",
                "gas_limit": "12000000",
                "max_gas_cap": "1500000",
                "max_fee_wei": "90000000000000000000",
                "relayer_budget_wei": "50000000000000000000",
                "pre_sign_simulated": False,
                "data_sha256": data_sha,
                "sender_tx_hash": "0x" + ("00" * 32),
                "function_selector": "0xdeadbeef",
                "allowed_contracts": [],
                "allowed_selectors": ["0xa9059cbb"],
                "allow_delegatecall": True,
                "per_user_daily_tx_cap": 500,
                "user_tx_count_today": 501,
                "session_token_sha256": "short",
                "receipt": {
                    "leaf_data": leaves[1],
                    "leaf_index": 1,
                    "total_leaves": len(leaves),
                    "proof_hex": [*mp["proof_hex"], "00" * 32],
                    "merkle_root_hex": mp["root_hex"],
                    "hmac_key": hmac_key,
                    "hmac_sha256_hex": "00" * 32,
                },
            },
        },
        {
            "fixture_id": "F03_KIPG_VALID_ATOMIC_BUNDLE",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_verify_gasless_bundle",
            "expected_ok": True,
            "expected_score": 100,
            "payload": {
                "chain_id": KAIROS_TESTNET_CHAIN_ID,
                "rpc_method": "kaia_sendRawTransactions",
                "bundle_txs": [
                    {"role": "LendTx", "nonce": "0"},
                    {"role": "GaslessApproveTx", "nonce": "17"},
                    {"role": "GaslessSwapTx", "nonce": "18"},
                ],
                "gsr_address": gsr_addr,
                "canonical_gsr_address": gsr_addr,
                "dex_registry_verified": True,
                "dex_address": dex_addr,
                "erc20_token": usdt_addr,
                "token_whitelisted": True,
                "fee_on_transfer": False,
                "rebasing": False,
                "slippage_bps": 50,
                "min_amount_out_wei": "25000000000000000000",
                "lend_repayment_wei": "21000000000000000000",
                "approve_amount_wei": "5000000",
                "required_swap_input_wei": "5000000",
                "bundle_ttl_sec": 60,
                "atomic_dry_run_ok": True,
                "revert_reason": "",
            },
        },
        {
            "fixture_id": "F04_KIPG_FOT_AND_RACE_HAZARD",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_verify_gasless_bundle",
            "expected_ok": False,
            "expected_score": 0,
            "payload": {
                "chain_id": KAIROS_TESTNET_CHAIN_ID,
                "rpc_method": "eth_sendRawTransaction",
                "bundle_txs": [
                    {"role": "LendTx", "nonce": "0"},
                    {"role": "GaslessApproveTx", "nonce": "17"},
                    {"role": "GaslessSwapTx", "nonce": "20"},
                ],
                "gsr_address": target_addr,
                "canonical_gsr_address": gsr_addr,
                "dex_registry_verified": False,
                "dex_address": "0x0000000000000000000000000000000000000000",
                "erc20_token": usdt_addr,
                "token_whitelisted": False,
                "fee_on_transfer": True,
                "rebasing": True,
                "slippage_bps": 0,
                "min_amount_out_wei": "10000000000000000000",
                "lend_repayment_wei": "21000000000000000000",
                "approve_amount_wei": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
                "required_swap_input_wei": "5000000",
                "bundle_ttl_sec": 900,
                "atomic_dry_run_ok": False,
                "revert_reason": "GSR_INSUFFICIENT_REPAYMENT",
            },
        },
        {
            "fixture_id": "F05_ACCT_ROLEBASED_AND_MINIDAPP_VALID",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_audit_account_keys",
            "expected_ok": True,
            "expected_score": 100,
            "payload": {
                "chain_id": KAIA_MAINNET_CHAIN_ID,
                "account_address": acct_addr,
                "account_role": "fee_payer_relayer",
                "account_key_type": "0x05",
                "account_nonce": "9",
                "key_update_commitment_sha256": valid_acct_commit,
                "weighted_multisig": {
                    "threshold": "3",
                    "keys": [
                        {"weight": "1", "pubkey": pk_a},
                        {"weight": "2", "pubkey": pk_b},
                        {"weight": "2", "pubkey": pk_c},
                    ],
                },
                "role_based": {
                    "role_transaction_keys": [pk_a],
                    "role_account_update_keys": [pk_d, pk_e],
                    "role_fee_payer_keys": [pk_b],
                },
                "precompile_config": {
                    "vm_log_address": KAIA_PRECOMPILES["vmLog"],
                    "fee_payer_address": KAIA_PRECOMPILES["feePayer"],
                    "validate_sender_address": KAIA_PRECOMPILES["validateSender"],
                    "checks_validate_sender_return": True,
                    "avoids_raw_ecrecover_assumption": True,
                },
                "mini_dapp_webview": {
                    "origin_pinned": True,
                    "allowed_origins": ["https://miniapp.kaia.io", "https://liff.line.me"],
                    "token_in_url_query": False,
                    "localstorage_private_key": False,
                    "human_readable_signing_preview": True,
                },
            },
        },
        {
            "fixture_id": "F06_ACCT_SPOF_ROLE_REUSE_AND_WEBVIEW_LEAK",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_audit_account_keys",
            "expected_ok": False,
            "expected_score": 0,
            "payload": {
                "chain_id": 9999,
                "account_address": acct_addr,
                "account_role": "treasury",
                "account_key_type": "0x03",
                "intentional_burn_lockout": False,
                "account_nonce": "9",
                "key_update_commitment_sha256": "00" * 32,
                "weighted_multisig": {
                    "threshold": "2",
                    "keys": [
                        {"weight": "2", "pubkey": pk_a},
                        {"weight": "1", "pubkey": pk_a},
                    ],
                },
                "role_based": {
                    "role_transaction_keys": [pk_a],
                    "role_account_update_keys": [pk_b],
                    "role_fee_payer_keys": [pk_b],
                },
                "precompile_config": {
                    "vm_log_address": "0x0000000000000000000000000000000000000001",
                    "fee_payer_address": KAIA_PRECOMPILES["feePayer"],
                    "validate_sender_address": KAIA_PRECOMPILES["validateSender"],
                    "checks_validate_sender_return": False,
                    "avoids_raw_ecrecover_assumption": False,
                },
                "mini_dapp_webview": {
                    "origin_pinned": False,
                    "allowed_origins": ["*"],
                    "token_in_url_query": True,
                    "localstorage_private_key": True,
                    "human_readable_signing_preview": False,
                },
            },
        },
        {
            "fixture_id": "F07_SOURCE_ALL_16_VULN",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_audit_source",
            "expected_ok": False,
            "expected_score": 0,
            "payload": {
                "filename": "unsafe_kaia_minidapp_relayer.sol",
                "source": vuln_source,
            },
        },
        {
            "fixture_id": "F08_SOURCE_HARDENED_COMMENT_TRAP",
            "synthetic_calibration_fixture": True,
            "tool": "kaiaguard_audit_source",
            "expected_ok": True,
            "expected_score": 100,
            "payload": {
                "filename": "hardened_kaia_minidapp.sol",
                "source": hardened_comment_trap,
            },
        },
    ]


def run_calibration_suite() -> dict[str, Any]:
    fixtures = get_calibration_fixtures()
    results: list[dict[str, Any]] = []
    all_match = True

    for fx in fixtures:
        tool = fx["tool"]
        if tool == "kaiaguard_audit_fee_delegation":
            res = audit_fee_delegation(fx["payload"])
        elif tool == "kaiaguard_verify_gasless_bundle":
            res = verify_gasless_bundle(fx["payload"])
        elif tool == "kaiaguard_audit_account_keys":
            res = audit_account_keys(fx["payload"])
        else:
            res = audit_kaia_source(fx["payload"]["source"], fx["payload"]["filename"])
        matched = res["ok"] == fx["expected_ok"] and res["score"] == fx["expected_score"]
        if not matched:
            all_match = False
        results.append({
            "fixture_id": fx["fixture_id"],
            "synthetic_calibration_fixture": True,
            "tool": tool,
            "ok": res["ok"],
            "score": res["score"],
            "expected_ok": fx["expected_ok"],
            "expected_score": fx["expected_score"],
            "matched": matched,
            "canonical_sha256": res["canonical_sha256"],
        })

    summary = {
        "service": SERVICE_NAME,
        "version": ENGINE_VERSION,
        "chain_ids": {
            "mainnet": KAIA_MAINNET_CHAIN_ID,
            "kairos_testnet": KAIROS_TESTNET_CHAIN_ID,
        },
        "synthetic_calibration_fixture": True,
        "rules": RULE_COUNTS,
        "rule_catalog_sha256": canonical_sha256(RULE_CATALOG),
        "fixtures_total": len(results),
        "fixtures_passed": sum(1 for r in results if r["matched"]),
        "all_matched": all_match,
        "results": results,
    }
    return {**summary, "suite_digest_sha256": canonical_sha256(summary)}
