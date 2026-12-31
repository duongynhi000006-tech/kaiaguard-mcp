# KaiaGuard-MCP v1.0.0

Offline, deterministic, zero-dependency security verification suite and stateless Cloudflare Pages Model Context Protocol (`MCP 2025-03-26`) server for **Kaia Mainnet (`Chain ID 8217`)**, **Kairos Testnet (`Chain ID 1001`)**, **KIP-247/KIP-245 Gas Abstraction**, **Native Fee Delegation**, **AccountKey Abstraction**, and **LINE Mini Dapp WebViews**.

- **License**: MIT (`LICENSE`)
- **Live Edge Endpoint**: `https://kaiaguard-mcp.pages.dev` (`/health`, `/mcp`, `/.well-known/mcp/server-card.json`)
- **1-Page IOK Proposal PDF**: `https://kaiaguard-mcp.pages.dev/KaiaGuard_MCP_Kaia_IOK_20k_Proposal.pdf`
- **Repository**: `https://github.com/duongynhi000006-tech/kaiaguard-mcp`
- **Applicant & Maintainer**: Nguyen Quang Huy (`duongynhi000005@gmail.com`, Telegram `@nhi2183`, Vietnam)

## Why Kaia Needs a Protocol-Native Verifier

Generic EVM linters miss Kaia's highest-impact production security surfaces across LINE Mini Dapps and sponsored onboarding flows:

1. **Native Fee Delegation (`TxTypeFeeDelegated*` `0x09..0x3a`)**: Relayers that countersign without pre-simulation (`eth_estimateGas`), bounded BigInt gas/wei caps, or canonical `SenderTxHash` commitment checks suffer gas-drain griefing and payload-swap exploits.
2. **KIP-247 / KIP-245 Gas Abstraction Bundles (`LendTx` + `GaslessApproveTx` + `GaslessSwapTx`)**: Submitting 2-tx bundles via single-tx `eth_sendRawTransaction` causes nonce race failures; accepting Fee-on-Transfer (`FoT`) tokens, unpinned `GaslessSwapRouter` addresses, or `MaxUint256` blind approvals breaks proposer repayment atomicity or drains user balances.
3. **Decoupled `AccountKey` & Kaia Precompiles (`0x3FD` / `0x3FE` / `0x3FF`)**: Raw `ecrecover()` breaks on `AccountKeyPublic`, `AccountKeyWeightedMultiSig`, and `AccountKeyRoleBased` accounts; sharing keys between hot `RoleFeePayer` and cold `RoleAccountUpdate` turns any relayer compromise into full account takeover.
4. **LINE / Mobile Mini Dapp WebViews**: Wildcard `window.postMessage(..., "*")`, session secrets in URL queries or `localStorage`, and blind-signing prompts create immediate account-takeover and approval-drain vectors.

## Architecture: 34 Deterministic Rules Across 4 Pillars

| Pillar | Rules | Count | Coverage |
| --- | --- | ---: | --- |
| Native Fee Delegation Guard | `FDEL-01..06` | 6 | Chain ID (`8217`/`1001`), `TxTypeFeeDelegated*` & `feeRatio`, pre-sign simulation + BigInt gas/wei drain caps, Keccak-256 `SenderTxHash`, contract/selector allowlist, rate limit + session SHA-256, `0x00`/`0x01` Merkle + RFC 4231 HMAC receipt |
| KIP-247 / KIP-245 Gasless Guard | `KIPG-01..06` | 6 | Atomic `kaia_sendRawTransactions` + `nonce+1`, pinned `GaslessSwapRouter` + `dexAddress`, whitelisted non-FoT/non-rebasing ERC-20, bounded slippage `[10..300]` bps + BigInt `minAmountOut >= lendRepayment`, exact `GaslessApproveTx` cap, TTL `[15..300]`s + dry run |
| AccountKey & Mini Dapp Guard | `ACCT-01..06` | 6 | `AccountKeyType` `0x01..0x05` & `AccountKeyFail` lockout guard, `AccountKeyWeightedMultiSig` BigInt quorum >= 2 / anti-SPOF / unique pubkeys, `AccountKeyRoleBased` strict `RoleFeePayer` vs `RoleAccountUpdate` isolation, `0x3FD`/`0x3FE`/`0x3FF` precompiles, Mini Dapp WebView origin/session checks, chain-bound commitment |
| Static SARIF 2.1.0 Auditor | `KAIA-01..16` | 16 | Comment-stripped (`//`, `/* */`, `#`) Solidity, relayer & Mini Dapp SDK static scanner with OASIS SARIF `2.1.0` output and `0` false positives on comment traps |
| **Total** | **All 4 Pillars** | **34** | **Bit-exact dual runtime (`Pure Web-Standard JS ESM` == `Pure Python 3.10+ stdlib`)** |

## Stateless MCP `2025-03-26` Tools (`5/5`)

1. `kaiaguard_audit_fee_delegation` (`FDEL-01..06`)
2. `kaiaguard_verify_gasless_bundle` (`KIPG-01..06`)
3. `kaiaguard_audit_account_keys` (`ACCT-01..06`)
4. `kaiaguard_audit_source` (`KAIA-01..16` -> OASIS SARIF `2.1.0`)
5. `kaiaguard_suite_summary` (`8/8` calibration fixtures + canonical SHA-256 digests)

## Quickstart (Zero Dependencies)

```bash
# Node.js >= 20 (Pure Web-Standard JS ESM)
node scripts/kaiaguard_cli.mjs --self-test
node scripts/kaiaguard_cli.mjs --audit-source path/to/minidapp_relayer.sol
node scripts/verify_stage_integrity.mjs
node --test tests/kaiaguard.test.mjs

# Python >= 3.10 (Pure stdlib, -O -B -W error clean)
python3 -O -B -W error python/kaiaguard_cli.py --self-test
python3 -O -B -W error -m unittest discover -s python -p "test_*.py" -v
```

## Kaia IOK Program Milestone Roadmap, KPIs & Budget (`$20,000 USD` equiv. KAIA)

- **Requested Budget**: **`$20,000 USD` equiv. KAIA** over `12` weeks (`3` verifiable milestones: **M1 `$7,000`** Wks 1-4 Core Kairos `1001` CLI/SARIF + GitHub Action + KIP-247/Fee-Delegation ruleset; **M2 `$7,000`** Wks 5-8 LINE Mini Dapp WebView + AccountKeyRoleBased SDK templates + stateless Cloudflare Pages MCP server; **M3 `$6,000`** Wks 9-12 Mainnet `8217` onboarding guides, `10+` reference templates, and ecosystem adoption workshops).
- **Optional Phase-1 Pilot**: **`$10,000 USD` equiv. KAIA** (`5` weeks) covering M1 + live Kairos `1001` / Mainnet `8217` CI/SARIF launch.
- **Concrete Kaia & LINE Mini Dapp Adoption KPIs (12-Week Targets)**:
  - `>= 30` Kaia / LINE Mini Dapp repositories integrating KaiaGuard-MCP SARIF `2.1.0` CI checks.
  - `>= 20` production Fee-Delegated relayer & KIP-247 gasless configurations audited against `FDEL-01..06` and `KIPG-01..06`.
  - `>= 10` open-source Kairos (`1001`) -> Mainnet (`8217`) hardened Mini Dapp & Paymaster starter templates published under MIT.
  - `>= 50` weekly stateless MCP tool invocations from AI coding assistants building on Kaia (`0` telemetry stored, aggregated via public edge request counts only).

## Provenance Disclosure

All `8` bundled reference fixtures (`F01..F08`) carry `synthetic_calibration_fixture: true` to provide deterministic offline calibration and bit-exact cross-runtime (`JS == Python`) verification. `KaiaGuard-MCP v1.0.0` is an independent open-source release with `$0` prior external funding.
