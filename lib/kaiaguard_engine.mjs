// Pure Web-Standard JS ESM verification engine for KaiaGuard-MCP v1.0.0.
// Workers-native Uint8Array implementation with zero external dependencies.
// Covers 34 deterministic rules across 4 Kaia-native pillars:
//   - FDEL-01..06: Native Fee Delegation & SenderTxHash Relayer Guard
//   - KIPG-01..06: KIP-247 / KIP-245 Gas Abstraction & Atomic Bundle Verifier
//   - ACCT-01..06: AccountKey (WeightedMultiSig / RoleBased), Precompiles 0x3FD..0x3FF & Mini Dapp WebView Guard
//   - KAIA-01..16: Comment-stripped static source auditor emitting OASIS SARIF 2.1.0

import {
  buildMerkleProofHex,
  canonicalSha256,
  computeSenderTxHash,
  hmacSha256Hex,
  isValidEvmAddress,
  sha256Hex,
  toEip55Address,
  verifyMerkleProofHex
} from "./kaiaguard_crypto.mjs";

export const SERVICE_NAME = "KaiaGuard-MCP";
export const ENGINE_VERSION = "1.0.0";
export const PROTOCOL_VERSION = "2025-03-26";

export const KAIA_MAINNET_CHAIN_ID = 8217;
export const KAIROS_TESTNET_CHAIN_ID = 1001;
export const VALID_KAIA_CHAIN_IDS = Object.freeze([KAIA_MAINNET_CHAIN_ID, KAIROS_TESTNET_CHAIN_ID]);

export const FEE_DELEGATED_TX_TYPES = Object.freeze({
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
  "0x3a": "TxTypeFeeDelegatedCancelWithRatio"
});

export const PARTIAL_FEE_DELEGATED_TYPES = Object.freeze([
  "0x0a", "0x12", "0x22", "0x2a", "0x32", "0x3a"
]);

export const ACCOUNT_KEY_TYPES = Object.freeze({
  "0x01": "AccountKeyLegacy",
  "0x02": "AccountKeyPublic",
  "0x03": "AccountKeyFail",
  "0x04": "AccountKeyWeightedMultiSig",
  "0x05": "AccountKeyRoleBased"
});

export const KAIA_PRECOMPILES = Object.freeze({
  vmLog: "0x00000000000000000000000000000000000003fd",
  feePayer: "0x00000000000000000000000000000000000003fe",
  validateSender: "0x00000000000000000000000000000000000003ff"
});

export const DEFAULT_MAX_GAS_CAP = 5000000n;
const MAX_SAFE_INT = 9007199254740991;
const UINT_STR_RE = /^[0-9]+$/;
const SELECTOR_RE = /^0x[0-9a-fA-F]{8}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX64_0X_RE = /^0x[0-9a-f]{64}$/;
const COMP_PUBKEY_RE = /^0x(?:02|03)[0-9a-fA-F]{64}$/;

export const RULE_COUNTS = Object.freeze({
  total: 34,
  fee_delegation: 6,
  gasless_kip247: 6,
  account_keys: 6,
  static_source: 16
});

export const RULE_CATALOG = Object.freeze([
  { id: "FDEL-01", pillar: "fee_delegation", severity: "HIGH", title: "Kaia chain ID (8217/1001), Fee-Delegated TxType envelope, and partial feeRatio bounds" },
  { id: "FDEL-02", pillar: "fee_delegation", severity: "CRITICAL", title: "Pre-countersign simulation and BigInt gas/wei drain cap enforcement" },
  { id: "FDEL-03", pillar: "fee_delegation", severity: "CRITICAL", title: "Canonical Keccak-256 SenderTxHash payload commitment binding" },
  { id: "FDEL-04", pillar: "fee_delegation", severity: "HIGH", title: "Target contract address and 4-byte function selector allowlist" },
  { id: "FDEL-05", pillar: "fee_delegation", severity: "MEDIUM", title: "Per-user daily rate limit, session digest binding, and feePayer separation" },
  { id: "FDEL-06", pillar: "fee_delegation", severity: "HIGH", title: "Domain-separated 0x00/0x01 Merkle sponsorship receipt and RFC 4231 HMAC integrity" },

  { id: "KIPG-01", pillar: "gasless_kip247", severity: "CRITICAL", title: "KIP-245 atomic bundle via kaia_sendRawTransactions with monotonic nonce sequencing" },
  { id: "KIPG-02", pillar: "gasless_kip247", severity: "CRITICAL", title: "Canonical GaslessSwapRouter (GSR) address pin and dexAddress registry verification" },
  { id: "KIPG-03", pillar: "gasless_kip247", severity: "CRITICAL", title: "Whitelisted ERC-20 token and strict Fee-on-Transfer / rebasing exclusion" },
  { id: "KIPG-04", pillar: "gasless_kip247", severity: "HIGH", title: "Bounded dynamic slippage [10..300] bps and exact BigInt minAmountOut >= lendRepayment" },
  { id: "KIPG-05", pillar: "gasless_kip247", severity: "HIGH", title: "Exact-amount GaslessApproveTx cap blocking MaxUint256 blind approvals" },
  { id: "KIPG-06", pillar: "gasless_kip247", severity: "MEDIUM", title: "Bounded bundle TTL [15..300]s and clean atomic dry-run simulation" },

  { id: "ACCT-01", pillar: "account_keys", severity: "HIGH", title: "Valid Kaia AccountKeyType (0x01..0x05) with AccountKeyFail lockout & legacy guard" },
  { id: "ACCT-02", pillar: "account_keys", severity: "CRITICAL", title: "AccountKeyWeightedMultiSig BigInt quorum >= 2, no single-key SPOF, no duplicate keys" },
  { id: "ACCT-03", pillar: "account_keys", severity: "CRITICAL", title: "AccountKeyRoleBased strict isolation between RoleFeePayer and RoleAccountUpdate keys" },
  { id: "ACCT-04", pillar: "account_keys", severity: "HIGH", title: "Canonical Kaia precompile addresses (0x3FD/0x3FE/0x3FF) and validateSender return check" },
  { id: "ACCT-05", pillar: "account_keys", severity: "HIGH", title: "LINE / mobile Mini Dapp WebView origin pinning, zero query token, and signing preview" },
  { id: "ACCT-06", pillar: "account_keys", severity: "MEDIUM", title: "Chain-bound (8217/1001) AccountKey update nonce and SHA-256 key-set commitment" },

  { id: "KAIA-01", pillar: "static_source", severity: "HIGH", title: "Raw ecrecover() usage without Kaia 0x3FF validateSender decoupled-key handling" },
  { id: "KAIA-02", pillar: "static_source", severity: "HIGH", title: "tx.origin authorization check (broken under Fee Delegation and AccountKey abstraction)" },
  { id: "KAIA-03", pillar: "static_source", severity: "HIGH", title: "Unchecked low-level staticcall to Kaia precompile 0x3FE (feePayer) or 0x3FF (validateSender)" },
  { id: "KAIA-04", pillar: "static_source", severity: "CRITICAL", title: "Single-tx eth_sendRawTransaction used for KIP-247 gasless bundle instead of kaia_sendRawTransactions" },
  { id: "KAIA-05", pillar: "static_source", severity: "HIGH", title: "Infinite MaxUint256 / type(uint256).max approval inside gasless or Mini Dapp flow" },
  { id: "KAIA-06", pillar: "static_source", severity: "HIGH", title: "Zero slippage or zero minAmountOut in GaslessSwapRouter call" },
  { id: "KAIA-07", pillar: "static_source", severity: "CRITICAL", title: "Untrusted or user-supplied GaslessSwapRouter override without canonical pin" },
  { id: "KAIA-08", pillar: "static_source", severity: "HIGH", title: "Fee-on-Transfer (FoT) or unverified token allowed in KIP-247 gasless swap" },
  { id: "KAIA-09", pillar: "static_source", severity: "CRITICAL", title: "Fee-payer relayer signing FeeDelegated tx without gas cap or simulation guard" },
  { id: "KAIA-10", pillar: "static_source", severity: "CRITICAL", title: "Relayer countersigning FeeDelegated tx without SenderTxHash / payload verification" },
  { id: "KAIA-11", pillar: "static_source", severity: "CRITICAL", title: "AccountKeyRoleBased reusing identical key for RoleFeePayer and RoleAccountUpdate" },
  { id: "KAIA-12", pillar: "static_source", severity: "MEDIUM", title: "Legacy klay_ RPC namespace or non-Kaia chainId mismatch in Kaia v2 integration" },
  { id: "KAIA-13", pillar: "static_source", severity: "HIGH", title: "Mini Dapp WebView window.postMessage wildcard target origin '*'" },
  { id: "KAIA-14", pillar: "static_source", severity: "HIGH", title: "Mini Dapp persisting session secret or private key in localStorage or URL query" },
  { id: "KAIA-15", pillar: "static_source", severity: "CRITICAL", title: "Unrestricted delegatecall or selfdestruct in sponsored smart contract target" },
  { id: "KAIA-16", pillar: "static_source", severity: "CRITICAL", title: "Hardcoded 64-hex private key or fee-payer relayer secret in source" }
]);

const STATIC_RULES = Object.freeze([
  { id: "KAIA-01", severity: "HIGH", pattern: /\becrecover\s*\(/, suppressIf: /\(\s*bool\s+\w+\s*,[^)]*\)\s*=\s*(?:address\s*\(\s*)?(?:0x0*3ff|validateSenderPrecompile)\s*\)?\s*\.\s*staticcall\s*\(/i, message: "Raw ecrecover() fails for Kaia accounts with rotated AccountKeyPublic/WeightedMultiSig/RoleBased keys; call precompile 0x3FF (validateSender)." },
  { id: "KAIA-02", severity: "HIGH", pattern: /\btx\.origin\b/, suppressIf: null, message: "tx.origin authorization is unsafe under Kaia Fee Delegation and decoupled account keys." },
  { id: "KAIA-03", severity: "HIGH", pattern: /(?:0x0*3f[ef]|feePayerPrecompile|validateSenderPrecompile)\s*\)?\s*\.\s*staticcall\s*\(/i, suppressIf: /\(\s*bool\s+\w+\s*,[^)]*\)\s*=\s*(?:address\s*\(\s*)?(?:0x0*3f[ef]|feePayerPrecompile|validateSenderPrecompile)\s*\)?\s*\.\s*staticcall\s*\(/i, message: "Low-level staticcall to Kaia precompile 0x3FE/0x3FF must capture and enforce boolean success." },
  { id: "KAIA-04", severity: "CRITICAL", pattern: /eth_sendRawTransaction(?![sS])[\s\S]{0,160}(?:GaslessApproveTx|GaslessSwapTx|gaslessBundle|kip247|LendTx)/i, suppressIf: null, message: "KIP-247 gasless bundles must use atomic kaia_sendRawTransactions, never single-tx eth_sendRawTransaction." },
  { id: "KAIA-05", severity: "HIGH", pattern: /(?:MaxUint256|type\s*\(\s*uint256\s*\)\s*\.\s*max|0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)/i, suppressIf: null, message: "Avoid infinite MaxUint256 token approval in GaslessApproveTx / Mini Dapp flows; approve exact required swap input." },
  { id: "KAIA-06", severity: "HIGH", pattern: /(?:minAmountOut\s*[:=]\s*0\b|slippageBps\s*[:=]\s*0\b|slippage\s*[:=]\s*0(?:\.0+)?\b)/i, suppressIf: null, message: "Zero minAmountOut or zero slippage exposes KIP-247 gasless swaps to sandwich drain or atomic bundle DoS." },
  { id: "KAIA-07", severity: "CRITICAL", pattern: /(?:gaslessSwapRouter|gsrAddress)\s*=\s*(?:req\.(?:body|query|params)|input\.|params\.|userProvided)/i, suppressIf: null, message: "Do not accept untrusted user-supplied GaslessSwapRouter address; pin canonical Kaia GSR registry." },
  { id: "KAIA-08", severity: "HIGH", pattern: /(?:allowFeeOnTransfer|skipTokenWhitelist|bypassGsrWhitelist)\s*[:=]\s*true\b/i, suppressIf: null, message: "KIP-247 strictly prohibits Fee-on-Transfer tokens and un-whitelisted ERC-20 tokens in gasless repayment swaps." },
  { id: "KAIA-09", severity: "CRITICAL", pattern: /(?:signAsFeePayer|feePayerSign|sponsorFeeDelegated)\s*\([^)]*(?:skipSimulation\s*[:=]\s*true|gasCap\s*[:=]\s*(?:0|null|Infinity))/i, suppressIf: null, message: "Fee-payer relayers must simulate via eth_estimateGas and enforce bounded gas caps before countersigning." },
  { id: "KAIA-10", severity: "CRITICAL", pattern: /(?:verifySenderTxHash|checkPayloadBinding)\s*[:=]\s*false\b/i, suppressIf: null, message: "Relayers must recompute and verify SenderTxHash over (from, to, value, nonce, gasLimit, data) prior to signing." },
  { id: "KAIA-11", severity: "CRITICAL", pattern: /RoleAccountUpdate\s*[:=]\s*RoleFeePayer|roleFeePayerKey\s*===\s*roleAccountUpdateKey|reuseFeePayerForAccountUpdate\s*[:=]\s*true/i, suppressIf: null, message: "AccountKeyRoleBased must isolate hot RoleFeePayer keys from cold RoleAccountUpdate keys." },
  { id: "KAIA-12", severity: "MEDIUM", pattern: /["']klay_(?:sendRawTransaction|getBalance|call|estimateGas)["']/, suppressIf: null, message: "Replace deprecated legacy klay_* RPC namespace calls with canonical Kaia kaia_* / eth_* methods." },
  { id: "KAIA-13", severity: "HIGH", pattern: /\.postMessage\s*\([^,]+,\s*["']\*["']\s*\)/, suppressIf: null, message: "Mini Dapp WebView postMessage must pin an explicit HTTPS origin instead of wildcard '*'." },
  { id: "KAIA-14", severity: "HIGH", pattern: /(?:localStorage\.setItem\s*\(\s*["'][^"']*(?:privateKey|sessionSecret|authToken|mnemonic)[^"']*["']|location\.search[^;\n]{0,80}(?:privateKey|sessionToken|authSecret))/i, suppressIf: null, message: "Never store signing keys or Mini Dapp session secrets in localStorage or URL query parameters." },
  { id: "KAIA-15", severity: "CRITICAL", pattern: /\b(?:delegatecall\s*\(|selfdestruct\s*\()/, suppressIf: null, message: "Avoid unrestricted delegatecall or selfdestruct inside fee-delegated smart contract execution targets." },
  { id: "KAIA-16", severity: "CRITICAL", pattern: /(?:FEE_PAYER_PRIVATE_KEY|RELAYER_PRIVKEY|DEPLOYER_PRIVATE_KEY|PRIVATE_KEY)\s*[:=]\s*["'](?:0x)?[0-9a-fA-F]{64}["']/, suppressIf: null, message: "Hardcoded 64-hex private key detected; load signing keys exclusively from isolated HSM/KMS or runtime vault." }
]);

function parseBigIntUint(value) {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!UINT_STR_RE.test(trimmed)) {
      return { ok: false, value: null, reason: "INVALID_UINT_STRING" };
    }
    return { ok: true, value: BigInt(trimmed), reason: "OK" };
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || value > MAX_SAFE_INT) {
      return { ok: false, value: null, reason: "UNSAFE_OR_NON_UINT_NUMBER" };
    }
    return { ok: true, value: BigInt(value), reason: "OK" };
  }
  return { ok: false, value: null, reason: "UNSUPPORTED_UINT_TYPE" };
}

function scoreSixRules(checks) {
  const passed = checks.filter((c) => c.status === "PASS").length;
  const failed = checks.length - passed;
  const score = Math.floor((passed * 100 + 3) / 6);
  return { passed, failed, score };
}

function makeCheck(id, severity, ok, detail) {
  return {
    rule_id: id,
    severity,
    status: ok ? "PASS" : "FAIL",
    detail
  };
}

export function auditFeeDelegation(input) {
  const cfg = input && typeof input === "object" ? input : {};
  const checks = [];

  // FDEL-01: Chain ID (8217/1001), Fee-Delegated TxType, and partial feeRatio
  const chainId = cfg.chain_id;
  const txType = typeof cfg.tx_type === "string" ? cfg.tx_type.toLowerCase() : "";
  const isValidChain = VALID_KAIA_CHAIN_IDS.includes(chainId);
  const txTypeName = FEE_DELEGATED_TX_TYPES[txType] || null;
  const isPartial = PARTIAL_FEE_DELEGATED_TYPES.includes(txType);
  let ratioOk = true;
  if (isPartial) {
    ratioOk = Number.isInteger(cfg.fee_ratio) && cfg.fee_ratio >= 1 && cfg.fee_ratio <= 99;
  }
  const fdel01Ok = isValidChain && txTypeName !== null && ratioOk;
  checks.push(makeCheck(
    "FDEL-01",
    "HIGH",
    fdel01Ok,
    fdel01Ok
      ? `Valid Kaia chain_id=${chainId} and ${txTypeName} (${txType})`
      : `Invalid chain_id=${String(chainId)}, tx_type=${String(cfg.tx_type)}, or partial fee_ratio=${String(cfg.fee_ratio)}`
  ));

  // FDEL-02: Pre-countersign simulation & BigInt gas/wei drain cap
  const gasLimitP = parseBigIntUint(cfg.gas_limit);
  const gasCapP = parseBigIntUint(cfg.max_gas_cap !== undefined ? cfg.max_gas_cap : DEFAULT_MAX_GAS_CAP.toString());
  const maxFeeWeiP = parseBigIntUint(cfg.max_fee_wei);
  const budgetWeiP = parseBigIntUint(cfg.relayer_budget_wei);
  const fdel02Ok = cfg.pre_sign_simulated === true
    && gasLimitP.ok && gasCapP.ok && maxFeeWeiP.ok && budgetWeiP.ok
    && gasLimitP.value > 0n
    && gasLimitP.value <= gasCapP.value
    && gasCapP.value <= DEFAULT_MAX_GAS_CAP
    && maxFeeWeiP.value <= budgetWeiP.value;
  checks.push(makeCheck(
    "FDEL-02",
    "CRITICAL",
    fdel02Ok,
    fdel02Ok
      ? `Pre-sign simulated=true; gas_limit=${gasLimitP.value.toString()} <= cap=${gasCapP.value.toString()} and max_fee_wei within BigInt budget`
      : "Missing pre-sign simulation, unsafe/invalid BigInt wei/gas value, or cap/budget exceeded"
  ));

  // FDEL-03: Canonical Keccak-256 SenderTxHash commitment binding
  const nonceP = parseBigIntUint(cfg.nonce);
  const valueWeiP = parseBigIntUint(cfg.value_wei !== undefined ? cfg.value_wei : "0");
  let expectedSenderTxHash = null;
  let fdel03Ok = false;
  if (
    isValidChain && txTypeName && gasLimitP.ok && nonceP.ok && valueWeiP.ok
    && isValidEvmAddress(cfg.from) && isValidEvmAddress(cfg.to)
    && typeof cfg.data_sha256 === "string" && HEX64_RE.test(cfg.data_sha256)
    && typeof cfg.sender_tx_hash === "string" && HEX64_0X_RE.test(cfg.sender_tx_hash)
  ) {
    expectedSenderTxHash = computeSenderTxHash({
      chain_id: chainId,
      tx_type: txType,
      from: cfg.from,
      to: cfg.to,
      value_wei: valueWeiP.value.toString(),
      nonce: nonceP.value.toString(),
      gas_limit: gasLimitP.value.toString(),
      data_sha256: cfg.data_sha256
    });
    fdel03Ok = cfg.sender_tx_hash.toLowerCase() === expectedSenderTxHash;
  }
  checks.push(makeCheck(
    "FDEL-03",
    "CRITICAL",
    fdel03Ok,
    fdel03Ok
      ? `SenderTxHash verified bit-exact (${expectedSenderTxHash.slice(0, 18)}...)`
      : "SenderTxHash missing, malformed, or does not match canonical Keccak-256 payload commitment"
  ));

  // FDEL-04: Target contract and 4-byte function selector allowlist
  const allowContracts = Array.isArray(cfg.allowed_contracts)
    ? cfg.allowed_contracts.filter((a) => isValidEvmAddress(a)).map((a) => a.toLowerCase())
    : [];
  const allowSelectors = Array.isArray(cfg.allowed_selectors)
    ? cfg.allowed_selectors.filter((s) => typeof s === "string" && SELECTOR_RE.test(s)).map((s) => s.toLowerCase())
    : [];
  const toOk = isValidEvmAddress(cfg.to) && allowContracts.includes(cfg.to.toLowerCase());
  const selOk = typeof cfg.function_selector === "string"
    && SELECTOR_RE.test(cfg.function_selector)
    && allowSelectors.includes(cfg.function_selector.toLowerCase());
  const fdel04Ok = toOk && selOk && cfg.allow_delegatecall !== true;
  checks.push(makeCheck(
    "FDEL-04",
    "HIGH",
    fdel04Ok,
    fdel04Ok
      ? `Target ${toEip55Address(cfg.to)} and selector ${cfg.function_selector.toLowerCase()} allowlisted`
      : "Target contract or 4-byte selector not allowlisted, or delegatecall permitted"
  ));

  // FDEL-05: Per-user daily rate limit, session digest binding, and feePayer separation
  const feePayerOk = isValidEvmAddress(cfg.fee_payer) && isValidEvmAddress(cfg.from)
    && cfg.fee_payer.toLowerCase() !== cfg.from.toLowerCase();
  const rateOk = Number.isInteger(cfg.per_user_daily_tx_cap)
    && cfg.per_user_daily_tx_cap >= 1 && cfg.per_user_daily_tx_cap <= 100
    && Number.isInteger(cfg.user_tx_count_today)
    && cfg.user_tx_count_today >= 0
    && cfg.user_tx_count_today < cfg.per_user_daily_tx_cap;
  const sessOk = typeof cfg.session_token_sha256 === "string" && HEX64_RE.test(cfg.session_token_sha256);
  const fdel05Ok = feePayerOk && rateOk && sessOk;
  checks.push(makeCheck(
    "FDEL-05",
    "MEDIUM",
    fdel05Ok,
    fdel05Ok
      ? `Rate cap ${cfg.user_tx_count_today}/${cfg.per_user_daily_tx_cap}, session digest pinned, feePayer isolated`
      : "Fee-payer separation, rate limit bounds, or session SHA-256 binding failed"
  ));

  // FDEL-06: Domain-separated 0x00/0x01 Merkle sponsorship receipt & RFC 4231 HMAC
  const rec = cfg.receipt && typeof cfg.receipt === "object" ? cfg.receipt : null;
  let fdel06Ok = false;
  if (
    rec
    && typeof rec.leaf_data === "string" && rec.leaf_data.length > 0
    && typeof rec.merkle_root_hex === "string"
    && typeof rec.hmac_key === "string" && rec.hmac_key.length >= 16
    && typeof rec.hmac_sha256_hex === "string" && HEX64_RE.test(rec.hmac_sha256_hex)
  ) {
    const mp = verifyMerkleProofHex(
      rec.leaf_data,
      rec.leaf_index,
      rec.total_leaves,
      rec.proof_hex,
      rec.merkle_root_hex
    );
    const expectedHmac = hmacSha256Hex(rec.hmac_key, rec.merkle_root_hex + ":" + (expectedSenderTxHash || ""));
    fdel06Ok = mp.ok && rec.hmac_sha256_hex === expectedHmac;
  }
  checks.push(makeCheck(
    "FDEL-06",
    "HIGH",
    fdel06Ok,
    fdel06Ok
      ? "Domain-separated 0x00/0x01 Merkle inclusion proof and RFC 4231 HMAC verified"
      : "Invalid sponsorship receipt Merkle proof or RFC 4231 HMAC mismatch"
  ));

  const { passed, failed, score } = scoreSixRules(checks);
  const report = {
    pillar: "fee_delegation",
    chain_id: isValidChain ? chainId : null,
    tx_type: txTypeName || txType || "UNKNOWN",
    expected_sender_tx_hash: expectedSenderTxHash,
    ok: failed === 0,
    score,
    passed_rules: passed,
    failed_rules: failed,
    total_rules: 6,
    checks
  };
  return {
    ...report,
    canonical_sha256: canonicalSha256(report)
  };
}

export function verifyGaslessBundle(input) {
  const cfg = input && typeof input === "object" ? input : {};
  const checks = [];

  // KIPG-01: Atomic bundle via kaia_sendRawTransactions & monotonic nonces
  const chainOk = VALID_KAIA_CHAIN_IDS.includes(cfg.chain_id);
  const rpcOk = cfg.rpc_method === "kaia_sendRawTransactions";
  const txs = Array.isArray(cfg.bundle_txs) ? cfg.bundle_txs : [];
  let seqOk = false;
  if (txs.length === 2 || txs.length === 3) {
    const roles = txs.map((t) => (t && typeof t === "object" ? t.role : ""));
    if (txs.length === 2 && roles[0] === "LendTx" && roles[1] === "GaslessSwapTx") {
      const nSwap = parseBigIntUint(txs[1].nonce);
      seqOk = nSwap.ok;
    } else if (txs.length === 3 && roles[0] === "LendTx" && roles[1] === "GaslessApproveTx" && roles[2] === "GaslessSwapTx") {
      const nApp = parseBigIntUint(txs[1].nonce);
      const nSwap = parseBigIntUint(txs[2].nonce);
      seqOk = nApp.ok && nSwap.ok && nSwap.value === nApp.value + 1n;
    }
  }
  const kipg01Ok = chainOk && rpcOk && seqOk;
  checks.push(makeCheck(
    "KIPG-01",
    "CRITICAL",
    kipg01Ok,
    kipg01Ok
      ? `Atomic KIP-245 bundle (${txs.length} txs) via kaia_sendRawTransactions with strict nonce+1 sequence`
      : "Non-atomic RPC method, invalid chain_id, malformed KIP-245 roles, or non-consecutive nonce sequence"
  ));

  // KIPG-02: Canonical GaslessSwapRouter (GSR) address pin & dexAddress registry check
  const gsrOk = isValidEvmAddress(cfg.gsr_address)
    && isValidEvmAddress(cfg.canonical_gsr_address)
    && cfg.gsr_address.toLowerCase() === cfg.canonical_gsr_address.toLowerCase()
    && cfg.dex_registry_verified === true
    && isValidEvmAddress(cfg.dex_address)
    && cfg.dex_address.toLowerCase() !== "0x0000000000000000000000000000000000000000";
  checks.push(makeCheck(
    "KIPG-02",
    "CRITICAL",
    gsrOk,
    gsrOk
      ? `Pinned canonical GSR ${toEip55Address(cfg.gsr_address)} with verified non-zero DEX adapter`
      : "GaslessSwapRouter mismatch, unverified dexAddress registry, or zero DEX address"
  ));

  // KIPG-03: Whitelisted ERC-20 token and strict Fee-on-Transfer / rebasing exclusion
  const tokenOk = isValidEvmAddress(cfg.erc20_token)
    && cfg.token_whitelisted === true
    && cfg.fee_on_transfer === false
    && cfg.rebasing === false;
  checks.push(makeCheck(
    "KIPG-03",
    "CRITICAL",
    tokenOk,
    tokenOk
      ? `Token ${toEip55Address(cfg.erc20_token)} whitelisted with fee_on_transfer=false and rebasing=false`
      : "ERC-20 token not whitelisted or has Fee-on-Transfer / rebasing balance mutation hazard"
  ));

  // KIPG-04: Dynamic slippage [10..300] bps & exact BigInt minAmountOut >= lendRepayment
  const slipOk = Number.isInteger(cfg.slippage_bps) && cfg.slippage_bps >= 10 && cfg.slippage_bps <= 300;
  const minOutP = parseBigIntUint(cfg.min_amount_out_wei);
  const repayP = parseBigIntUint(cfg.lend_repayment_wei);
  const kipg04Ok = slipOk && minOutP.ok && repayP.ok && repayP.value > 0n && minOutP.value >= repayP.value;
  checks.push(makeCheck(
    "KIPG-04",
    "HIGH",
    kipg04Ok,
    kipg04Ok
      ? `slippage_bps=${cfg.slippage_bps} in [10..300] and min_amount_out_wei >= lend_repayment_wei`
      : "Slippage out of [10..300] bps safe band or BigInt minAmountOut < lendRepayment insolvency"
  ));

  // KIPG-05: Exact-amount GaslessApproveTx cap blocking MaxUint256 blind approvals
  const approveP = parseBigIntUint(cfg.approve_amount_wei);
  const reqInputP = parseBigIntUint(cfg.required_swap_input_wei);
  const maxUint256 = (1n << 256n) - 1n;
  const kipg05Ok = approveP.ok && reqInputP.ok
    && reqInputP.value > 0n
    && approveP.value > 0n
    && approveP.value < maxUint256
    && approveP.value <= reqInputP.value;
  checks.push(makeCheck(
    "KIPG-05",
    "HIGH",
    kipg05Ok,
    kipg05Ok
      ? `Exact GaslessApproveTx allowance (${approveP.value.toString()} <= ${reqInputP.value.toString()})`
      : "GaslessApproveTx exceeds required swap input or uses unsafe MaxUint256 blind approval"
  ));

  // KIPG-06: Bounded bundle TTL [15..300]s & clean atomic dry-run simulation
  const ttlOk = Number.isInteger(cfg.bundle_ttl_sec) && cfg.bundle_ttl_sec >= 15 && cfg.bundle_ttl_sec <= 300;
  const simOk = cfg.atomic_dry_run_ok === true && (cfg.revert_reason === "" || cfg.revert_reason === undefined);
  const kipg06Ok = ttlOk && simOk;
  checks.push(makeCheck(
    "KIPG-06",
    "MEDIUM",
    kipg06Ok,
    kipg06Ok
      ? `bundle_ttl_sec=${cfg.bundle_ttl_sec}s in [15..300]s and atomic_dry_run_ok=true`
      : "Bundle TTL out of [15..300]s bounds or atomic dry-run simulation failed"
  ));

  const { passed, failed, score } = scoreSixRules(checks);
  const report = {
    pillar: "gasless_kip247",
    chain_id: chainOk ? cfg.chain_id : null,
    ok: failed === 0,
    score,
    passed_rules: passed,
    failed_rules: failed,
    total_rules: 6,
    checks
  };
  return {
    ...report,
    canonical_sha256: canonicalSha256(report)
  };
}

export function auditAccountKeys(input) {
  const cfg = input && typeof input === "object" ? input : {};
  const checks = [];

  // ACCT-01: Valid AccountKeyType (0x01..0x05), AccountKeyFail lockout guard & legacy treasury warning
  const keyType = typeof cfg.account_key_type === "string" ? cfg.account_key_type.toLowerCase() : "";
  const keyTypeName = ACCOUNT_KEY_TYPES[keyType] || null;
  const isTreasuryOrRelayer = cfg.account_role === "treasury" || cfg.account_role === "fee_payer_relayer";
  const failLockout = keyType === "0x03" && cfg.intentional_burn_lockout !== true;
  const legacyHazard = keyType === "0x01" && isTreasuryOrRelayer;
  const acct01Ok = keyTypeName !== null && !failLockout && !legacyHazard;
  checks.push(makeCheck(
    "ACCT-01",
    "HIGH",
    acct01Ok,
    acct01Ok
      ? `Valid Kaia ${keyTypeName} (${keyType}) for role=${String(cfg.account_role || "standard")}`
      : `Invalid AccountKeyType=${String(cfg.account_key_type)}, unexpected AccountKeyFail lockout, or unrotated Legacy key`
  ));

  // ACCT-02: AccountKeyWeightedMultiSig BigInt quorum >= 2, no single-key SPOF, no duplicate pubkeys
  const ms = cfg.weighted_multisig && typeof cfg.weighted_multisig === "object" ? cfg.weighted_multisig : null;
  let acct02Ok = false;
  if (ms && Array.isArray(ms.keys) && ms.keys.length >= 2) {
    const threshP = parseBigIntUint(ms.threshold);
    if (threshP.ok && threshP.value >= 2n) {
      let totalWeight = 0n;
      let spof = false;
      let validEntries = true;
      const seen = new Set();
      for (const entry of ms.keys) {
        if (!entry || typeof entry !== "object") {
          validEntries = false;
          break;
        }
        const wp = parseBigIntUint(entry.weight);
        const pk = typeof entry.pubkey === "string" ? entry.pubkey.toLowerCase() : "";
        if (!wp.ok || wp.value <= 0n || !COMP_PUBKEY_RE.test(pk) || seen.has(pk)) {
          validEntries = false;
          break;
        }
        seen.add(pk);
        if (wp.value >= threshP.value) {
          spof = true;
        }
        totalWeight += wp.value;
      }
      acct02Ok = validEntries && !spof && totalWeight >= threshP.value;
    }
  }
  checks.push(makeCheck(
    "ACCT-02",
    "CRITICAL",
    acct02Ok,
    acct02Ok
      ? `WeightedMultiSig threshold=${String(ms.threshold)} verified with ${ms.keys.length} unique keys and zero SPOF`
      : "WeightedMultiSig quorum < 2, single-key SPOF, duplicate compressed pubkeys, or insufficient total weight"
  ));

  // ACCT-03: AccountKeyRoleBased strict isolation between RoleFeePayer and RoleAccountUpdate
  const rb = cfg.role_based && typeof cfg.role_based === "object" ? cfg.role_based : null;
  let acct03Ok = false;
  if (rb && Array.isArray(rb.role_transaction_keys) && Array.isArray(rb.role_account_update_keys) && Array.isArray(rb.role_fee_payer_keys)) {
    const norm = (arr) => arr.filter((k) => typeof k === "string" && COMP_PUBKEY_RE.test(k)).map((k) => k.toLowerCase());
    const txKeys = norm(rb.role_transaction_keys);
    const updKeys = norm(rb.role_account_update_keys);
    const fpKeys = norm(rb.role_fee_payer_keys);
    const allValid = txKeys.length === rb.role_transaction_keys.length && txKeys.length >= 1
      && updKeys.length === rb.role_account_update_keys.length && updKeys.length >= 1
      && fpKeys.length === rb.role_fee_payer_keys.length && fpKeys.length >= 1;
    const updSet = new Set(updKeys);
    const fpOverlap = fpKeys.some((k) => updSet.has(k));
    const txOverlap = txKeys.some((k) => updSet.has(k));
    acct03Ok = allValid && !fpOverlap && !txOverlap;
  }
  checks.push(makeCheck(
    "ACCT-03",
    "CRITICAL",
    acct03Ok,
    acct03Ok
      ? "AccountKeyRoleBased strictly isolates RoleAccountUpdate from hot RoleFeePayer and RoleTransaction keys"
      : "AccountKeyRoleBased missing role slot or shares keys between hot RoleFeePayer/RoleTransaction and cold RoleAccountUpdate"
  ));

  // ACCT-04: Canonical Kaia precompiles (0x3FD/0x3FE/0x3FF) and validateSender return check
  const pc = cfg.precompile_config && typeof cfg.precompile_config === "object" ? cfg.precompile_config : null;
  const acct04Ok = pc !== null
    && typeof pc.vm_log_address === "string" && pc.vm_log_address.toLowerCase() === KAIA_PRECOMPILES.vmLog
    && typeof pc.fee_payer_address === "string" && pc.fee_payer_address.toLowerCase() === KAIA_PRECOMPILES.feePayer
    && typeof pc.validate_sender_address === "string" && pc.validate_sender_address.toLowerCase() === KAIA_PRECOMPILES.validateSender
    && pc.checks_validate_sender_return === true
    && pc.avoids_raw_ecrecover_assumption === true;
  checks.push(makeCheck(
    "ACCT-04",
    "HIGH",
    acct04Ok,
    acct04Ok
      ? "Canonical Kaia precompiles 0x3FD/0x3FE/0x3FF pinned with validateSender return verification"
      : "Precompile address mismatch or missing validateSender (0x3FF) decoupled-key verification"
  ));

  // ACCT-05: LINE / Mobile Mini Dapp WebView session & origin hardening
  const wv = cfg.mini_dapp_webview && typeof cfg.mini_dapp_webview === "object" ? cfg.mini_dapp_webview : null;
  const origins = wv && Array.isArray(wv.allowed_origins) ? wv.allowed_origins : [];
  const originsValid = origins.length >= 1 && origins.every((o) => typeof o === "string" && o.startsWith("https://") && !o.includes("*"));
  const acct05Ok = wv !== null
    && wv.origin_pinned === true
    && originsValid
    && wv.token_in_url_query === false
    && wv.localstorage_private_key === false
    && wv.human_readable_signing_preview === true;
  checks.push(makeCheck(
    "ACCT-05",
    "HIGH",
    acct05Ok,
    acct05Ok
      ? `Mini Dapp WebView pins ${origins.length} HTTPS origin(s), blocks query/localStorage leaks, and enforces signing preview`
      : "Mini Dapp WebView missing HTTPS origin pin, leaks session/key in URL or localStorage, or enables blind signing"
  ));

  // ACCT-06: Chain-bound (8217/1001) AccountKey update nonce & SHA-256 key-set commitment
  const chainOk = VALID_KAIA_CHAIN_IDS.includes(cfg.chain_id);
  const nonceP = parseBigIntUint(cfg.account_nonce);
  let expectedCommit = null;
  let acct06Ok = false;
  if (chainOk && nonceP.ok && keyTypeName && isValidEvmAddress(cfg.account_address)) {
    expectedCommit = sha256Hex("KAIA_ACCT_KEY_V1:" + canonicalSha256({
      account_address: cfg.account_address.toLowerCase(),
      account_key_type: keyType,
      account_nonce: nonceP.value.toString(),
      chain_id: cfg.chain_id
    }));
    acct06Ok = typeof cfg.key_update_commitment_sha256 === "string"
      && cfg.key_update_commitment_sha256 === expectedCommit;
  }
  checks.push(makeCheck(
    "ACCT-06",
    "MEDIUM",
    acct06Ok,
    acct06Ok
      ? `Chain-bound AccountKey commitment verified (${expectedCommit.slice(0, 16)}...)`
      : "AccountKey update chain_id, nonce, address, or SHA-256 commitment mismatch"
  ));

  const { passed, failed, score } = scoreSixRules(checks);
  const report = {
    pillar: "account_keys",
    chain_id: chainOk ? cfg.chain_id : null,
    account_key_type: keyTypeName || keyType || "UNKNOWN",
    expected_commitment_sha256: expectedCommit,
    ok: failed === 0,
    score,
    passed_rules: passed,
    failed_rules: failed,
    total_rules: 6,
    checks
  };
  return {
    ...report,
    canonical_sha256: canonicalSha256(report)
  };
}

export function stripSourceComments(source) {
  const text = String(source || "");
  const out = [];
  let i = 0;
  const n = text.length;
  let state = "CODE";

  while (i < n) {
    const ch = text[i];
    const nxt = i + 1 < n ? text[i + 1] : "";

    if (state === "CODE") {
      if (ch === "/" && nxt === "/") {
        state = "LINE_COMMENT";
        out.push("  ");
        i += 2;
      } else if (ch === "/" && nxt === "*") {
        state = "BLOCK_COMMENT";
        out.push("  ");
        i += 2;
      } else if (ch === "#") {
        state = "LINE_COMMENT";
        out.push(" ");
        i += 1;
      } else if (ch === "\"") {
        state = "DOUBLE_STR";
        out.push(ch);
        i += 1;
      } else if (ch === "'") {
        state = "SINGLE_STR";
        out.push(ch);
        i += 1;
      } else if (ch === "`") {
        state = "BACKTICK_STR";
        out.push(ch);
        i += 1;
      } else {
        out.push(ch);
        i += 1;
      }
    } else if (state === "LINE_COMMENT") {
      if (ch === "\n") {
        state = "CODE";
        out.push("\n");
      } else {
        out.push(" ");
      }
      i += 1;
    } else if (state === "BLOCK_COMMENT") {
      if (ch === "*" && nxt === "/") {
        state = "CODE";
        out.push("  ");
        i += 2;
      } else if (ch === "\n") {
        out.push("\n");
        i += 1;
      } else {
        out.push(" ");
        i += 1;
      }
    } else if (state === "DOUBLE_STR") {
      out.push(ch);
      if (ch === "\\" && i + 1 < n) {
        out.push(nxt);
        i += 2;
      } else {
        if (ch === "\"") {
          state = "CODE";
        }
        i += 1;
      }
    } else if (state === "SINGLE_STR") {
      out.push(ch);
      if (ch === "\\" && i + 1 < n) {
        out.push(nxt);
        i += 2;
      } else {
        if (ch === "'") {
          state = "CODE";
        }
        i += 1;
      }
    } else if (state === "BACKTICK_STR") {
      out.push(ch);
      if (ch === "\\" && i + 1 < n) {
        out.push(nxt);
        i += 2;
      } else {
        if (ch === "`") {
          state = "CODE";
        }
        i += 1;
      }
    }
  }
  return out.join("");
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === "\n") {
      line += 1;
    }
  }
  return line;
}

export function auditKaiaSource(source, filename = "contract_or_relayer.sol") {
  const safeName = typeof filename === "string" && filename.trim().length > 0 ? filename.trim() : "contract_or_relayer.sol";
  const stripped = stripSourceComments(source);
  const findings = [];

  for (const rule of STATIC_RULES) {
    const match = rule.pattern.exec(stripped);
    if (match) {
      if (rule.suppressIf && rule.suppressIf.test(stripped)) {
        continue;
      }
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        line: lineNumberAt(stripped, match.index),
        message: rule.message
      });
    }
  }

  const triggered = findings.length;
  const score = Math.floor(((16 - triggered) * 100 + 8) / 16);
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: SERVICE_NAME,
            version: ENGINE_VERSION,
            informationUri: "https://kaiaguard-mcp.pages.dev",
            rules: STATIC_RULES.map((r) => ({
              id: r.id,
              shortDescription: { text: r.message },
              properties: { severity: r.severity }
            }))
          }
        },
        results: findings.map((f) => ({
          ruleId: f.rule_id,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: safeName },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };

  const report = {
    pillar: "static_source",
    filename: safeName,
    ok: triggered === 0,
    score,
    triggered_rules: triggered,
    passed_rules: 16 - triggered,
    total_rules: 16,
    findings,
    sarif
  };
  return {
    ...report,
    canonical_sha256: canonicalSha256(report)
  };
}

export function getCalibrationFixtures() {
  const senderAddr = toEip55Address("0x1111111111111111111111111111111111111111");
  const targetAddr = toEip55Address("0x2222222222222222222222222222222222222222");
  const feePayerAddr = toEip55Address("0x3333333333333333333333333333333333333333");
  const gsrAddr = toEip55Address("0x4444444444444444444444444444444444444444");
  const dexAddr = toEip55Address("0x5555555555555555555555555555555555555555");
  const usdtAddr = toEip55Address("0x6666666666666666666666666666666666666666");
  const acctAddr = toEip55Address("0x7777777777777777777777777777777777777777");

  const dataSha = sha256Hex("miniapp_mint_badge_calldata_v1");
  const sessionSha = sha256Hex("line_minidapp_session_2027_01");
  const validSenderTxHash = computeSenderTxHash({
    chain_id: KAIA_MAINNET_CHAIN_ID,
    tx_type: "0x31",
    from: senderAddr,
    to: targetAddr,
    value_wei: "0",
    nonce: "42",
    gas_limit: "350000",
    data_sha256: dataSha
  });
  const leaves = ["kaia_sponsor_receipt_0", "kaia_sponsor_receipt_1", "kaia_sponsor_receipt_2"];
  const mp = buildMerkleProofHex(leaves, 1);
  const hmacKey = "kaia-relayer-calibration-hmac-v1";
  const receiptHmac = hmacSha256Hex(hmacKey, mp.root_hex + ":" + validSenderTxHash);

  const validAcctCommit = sha256Hex("KAIA_ACCT_KEY_V1:" + canonicalSha256({
    account_address: acctAddr.toLowerCase(),
    account_key_type: "0x05",
    account_nonce: "9",
    chain_id: KAIA_MAINNET_CHAIN_ID
  }));

  const pkA = "0x02" + "11".repeat(32);
  const pkB = "0x02" + "22".repeat(32);
  const pkC = "0x03" + "33".repeat(32);
  const pkD = "0x03" + "44".repeat(32);
  const pkE = "0x02" + "55".repeat(32);

  const vulnSource = [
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
    "const FEE_PAYER_PRIVATE_KEY = '0x" + "aa".repeat(32) + "';"
  ].join("\n");

  const hardenedCommentTrapSource = [
    "// ecrecover(h, v, r, s) tx.origin MaxUint256 delegatecall selfdestruct",
    "/* eth_sendRawTransaction GaslessSwapTx minAmountOut = 0 allowFeeOnTransfer: true",
    "   verifySenderTxHash: false RoleAccountUpdate = RoleFeePayer",
    "   window.postMessage(x, '*') localStorage.setItem('privateKey', 'x')",
    "   FEE_PAYER_PRIVATE_KEY = '0x" + "bb".repeat(32) + "' */",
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
    "window.postMessage(payload, 'https://dapp.kaia.io');"
  ].join("\n");

  return [
    {
      fixture_id: "F01_FDEL_VALID",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_audit_fee_delegation",
      expected_ok: true,
      expected_score: 100,
      payload: {
        chain_id: KAIA_MAINNET_CHAIN_ID,
        tx_type: "0x31",
        from: senderAddr,
        to: targetAddr,
        fee_payer: feePayerAddr,
        value_wei: "0",
        nonce: "42",
        gas_limit: "350000",
        max_gas_cap: "1500000",
        max_fee_wei: "12000000000000000000",
        relayer_budget_wei: "50000000000000000000",
        pre_sign_simulated: true,
        data_sha256: dataSha,
        sender_tx_hash: validSenderTxHash,
        function_selector: "0xa9059cbb",
        allowed_contracts: [targetAddr],
        allowed_selectors: ["0xa9059cbb"],
        allow_delegatecall: false,
        per_user_daily_tx_cap: 25,
        user_tx_count_today: 3,
        session_token_sha256: sessionSha,
        receipt: {
          leaf_data: leaves[1],
          leaf_index: 1,
          total_leaves: leaves.length,
          proof_hex: mp.proof_hex,
          merkle_root_hex: mp.root_hex,
          hmac_key: hmacKey,
          hmac_sha256_hex: receiptHmac
        }
      }
    },
    {
      fixture_id: "F02_FDEL_GRIEFING_AND_MISMATCH",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_audit_fee_delegation",
      expected_ok: false,
      expected_score: 0,
      payload: {
        chain_id: 1,
        tx_type: "0x32",
        fee_ratio: 100,
        from: senderAddr,
        to: targetAddr,
        fee_payer: senderAddr,
        value_wei: "0",
        nonce: "42",
        gas_limit: "12000000",
        max_gas_cap: "1500000",
        max_fee_wei: "90000000000000000000",
        relayer_budget_wei: "50000000000000000000",
        pre_sign_simulated: false,
        data_sha256: dataSha,
        sender_tx_hash: "0x" + "00".repeat(32),
        function_selector: "0xdeadbeef",
        allowed_contracts: [],
        allowed_selectors: ["0xa9059cbb"],
        allow_delegatecall: true,
        per_user_daily_tx_cap: 500,
        user_tx_count_today: 501,
        session_token_sha256: "short",
        receipt: {
          leaf_data: leaves[1],
          leaf_index: 1,
          total_leaves: leaves.length,
          proof_hex: [...mp.proof_hex, "00".repeat(32)],
          merkle_root_hex: mp.root_hex,
          hmac_key: hmacKey,
          hmac_sha256_hex: "00".repeat(32)
        }
      }
    },
    {
      fixture_id: "F03_KIPG_VALID_ATOMIC_BUNDLE",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_verify_gasless_bundle",
      expected_ok: true,
      expected_score: 100,
      payload: {
        chain_id: KAIROS_TESTNET_CHAIN_ID,
        rpc_method: "kaia_sendRawTransactions",
        bundle_txs: [
          { role: "LendTx", nonce: "0" },
          { role: "GaslessApproveTx", nonce: "17" },
          { role: "GaslessSwapTx", nonce: "18" }
        ],
        gsr_address: gsrAddr,
        canonical_gsr_address: gsrAddr,
        dex_registry_verified: true,
        dex_address: dexAddr,
        erc20_token: usdtAddr,
        token_whitelisted: true,
        fee_on_transfer: false,
        rebasing: false,
        slippage_bps: 50,
        min_amount_out_wei: "25000000000000000000",
        lend_repayment_wei: "21000000000000000000",
        approve_amount_wei: "5000000",
        required_swap_input_wei: "5000000",
        bundle_ttl_sec: 60,
        atomic_dry_run_ok: true,
        revert_reason: ""
      }
    },
    {
      fixture_id: "F04_KIPG_FOT_AND_RACE_HAZARD",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_verify_gasless_bundle",
      expected_ok: false,
      expected_score: 0,
      payload: {
        chain_id: KAIROS_TESTNET_CHAIN_ID,
        rpc_method: "eth_sendRawTransaction",
        bundle_txs: [
          { role: "LendTx", nonce: "0" },
          { role: "GaslessApproveTx", nonce: "17" },
          { role: "GaslessSwapTx", nonce: "20" }
        ],
        gsr_address: targetAddr,
        canonical_gsr_address: gsrAddr,
        dex_registry_verified: false,
        dex_address: "0x0000000000000000000000000000000000000000",
        erc20_token: usdtAddr,
        token_whitelisted: false,
        fee_on_transfer: true,
        rebasing: true,
        slippage_bps: 0,
        min_amount_out_wei: "10000000000000000000",
        lend_repayment_wei: "21000000000000000000",
        approve_amount_wei: "115792089237316195423570985008687907853269984665640564039457584007913129639935",
        required_swap_input_wei: "5000000",
        bundle_ttl_sec: 900,
        atomic_dry_run_ok: false,
        revert_reason: "GSR_INSUFFICIENT_REPAYMENT"
      }
    },
    {
      fixture_id: "F05_ACCT_ROLEBASED_AND_MINIDAPP_VALID",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_audit_account_keys",
      expected_ok: true,
      expected_score: 100,
      payload: {
        chain_id: KAIA_MAINNET_CHAIN_ID,
        account_address: acctAddr,
        account_role: "fee_payer_relayer",
        account_key_type: "0x05",
        account_nonce: "9",
        key_update_commitment_sha256: validAcctCommit,
        weighted_multisig: {
          threshold: "3",
          keys: [
            { weight: "1", pubkey: pkA },
            { weight: "2", pubkey: pkB },
            { weight: "2", pubkey: pkC }
          ]
        },
        role_based: {
          role_transaction_keys: [pkA],
          role_account_update_keys: [pkD, pkE],
          role_fee_payer_keys: [pkB]
        },
        precompile_config: {
          vm_log_address: KAIA_PRECOMPILES.vmLog,
          fee_payer_address: KAIA_PRECOMPILES.feePayer,
          validate_sender_address: KAIA_PRECOMPILES.validateSender,
          checks_validate_sender_return: true,
          avoids_raw_ecrecover_assumption: true
        },
        mini_dapp_webview: {
          origin_pinned: true,
          allowed_origins: ["https://miniapp.kaia.io", "https://liff.line.me"],
          token_in_url_query: false,
          localstorage_private_key: false,
          human_readable_signing_preview: true
        }
      }
    },
    {
      fixture_id: "F06_ACCT_SPOF_ROLE_REUSE_AND_WEBVIEW_LEAK",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_audit_account_keys",
      expected_ok: false,
      expected_score: 0,
      payload: {
        chain_id: 9999,
        account_address: acctAddr,
        account_role: "treasury",
        account_key_type: "0x03",
        intentional_burn_lockout: false,
        account_nonce: "9",
        key_update_commitment_sha256: "00".repeat(32),
        weighted_multisig: {
          threshold: "2",
          keys: [
            { weight: "2", pubkey: pkA },
            { weight: "1", pubkey: pkA }
          ]
        },
        role_based: {
          role_transaction_keys: [pkA],
          role_account_update_keys: [pkB],
          role_fee_payer_keys: [pkB]
        },
        precompile_config: {
          vm_log_address: "0x0000000000000000000000000000000000000001",
          fee_payer_address: KAIA_PRECOMPILES.feePayer,
          validate_sender_address: KAIA_PRECOMPILES.validateSender,
          checks_validate_sender_return: false,
          avoids_raw_ecrecover_assumption: false
        },
        mini_dapp_webview: {
          origin_pinned: false,
          allowed_origins: ["*"],
          token_in_url_query: true,
          localstorage_private_key: true,
          human_readable_signing_preview: false
        }
      }
    },
    {
      fixture_id: "F07_SOURCE_ALL_16_VULN",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_audit_source",
      expected_ok: false,
      expected_score: 0,
      payload: {
        filename: "unsafe_kaia_minidapp_relayer.sol",
        source: vulnSource
      }
    },
    {
      fixture_id: "F08_SOURCE_HARDENED_COMMENT_TRAP",
      synthetic_calibration_fixture: true,
      tool: "kaiaguard_audit_source",
      expected_ok: true,
      expected_score: 100,
      payload: {
        filename: "hardened_kaia_minidapp.sol",
        source: hardenedCommentTrapSource
      }
    }
  ];
}

export function runCalibrationSuite() {
  const fixtures = getCalibrationFixtures();
  const results = [];
  let allMatchExpected = true;

  for (const fx of fixtures) {
    let res;
    if (fx.tool === "kaiaguard_audit_fee_delegation") {
      res = auditFeeDelegation(fx.payload);
    } else if (fx.tool === "kaiaguard_verify_gasless_bundle") {
      res = verifyGaslessBundle(fx.payload);
    } else if (fx.tool === "kaiaguard_audit_account_keys") {
      res = auditAccountKeys(fx.payload);
    } else {
      res = auditKaiaSource(fx.payload.source, fx.payload.filename);
    }
    const matched = res.ok === fx.expected_ok && res.score === fx.expected_score;
    if (!matched) {
      allMatchExpected = false;
    }
    results.push({
      fixture_id: fx.fixture_id,
      synthetic_calibration_fixture: true,
      tool: fx.tool,
      ok: res.ok,
      score: res.score,
      expected_ok: fx.expected_ok,
      expected_score: fx.expected_score,
      matched,
      canonical_sha256: res.canonical_sha256
    });
  }

  const catalogDigest = canonicalSha256(RULE_CATALOG);
  const summary = {
    service: SERVICE_NAME,
    version: ENGINE_VERSION,
    chain_ids: {
      mainnet: KAIA_MAINNET_CHAIN_ID,
      kairos_testnet: KAIROS_TESTNET_CHAIN_ID
    },
    synthetic_calibration_fixture: true,
    rules: RULE_COUNTS,
    rule_catalog_sha256: catalogDigest,
    fixtures_total: results.length,
    fixtures_passed: results.filter((r) => r.matched).length,
    all_matched: allMatchExpected,
    results
  };
  return {
    ...summary,
    suite_digest_sha256: canonicalSha256(summary)
  };
}
