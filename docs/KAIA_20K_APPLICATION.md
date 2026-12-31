# Kaia DLT Foundation - IOK Program Application (`KaiaGuard-MCP v1.0.0`)

- **Portal**: `https://docs.google.com/forms/d/e/1FAIpQLSeJ9mzSwrs9DAKR8BXHW90PJLysQVZMUet0c_JFnNDfKUjEiQ/viewform` (linked from `https://www.kaia.io/iok-submission` via `https://forms.gle/9Euo28p1AsH39yHx7`)
- **Format**: Single-page (`0` page breaks), zero-CAPTCHA, zero-login Google Form (`14` fields: `11` required, `3` optional)
- **Live Repo**: `https://github.com/duongynhi000006-tech/kaiaguard-mcp`
- **Live MCP & Docs**: `https://kaiaguard-mcp.pages.dev`
- **1-Page Proposal PDF**: `https://kaiaguard-mcp.pages.dev/KaiaGuard_MCP_Kaia_IOK_20k_Proposal.pdf`

## 1:1 Form Field Mapping (`14/14`)

1. **Project Name (`entry.1580909230`, required)**: `KaiaGuard-MCP`
2. **Main Contact Person (Name & Role) (`entry.512587474`, required)**: `Nguyen Quang Huy - Solo Open-Source Maintainer & Security Engineer`
3. **Contact Email and Telegram Handle (`entry.1786938250`, required)**: `duongynhi000005@gmail.com | Telegram: @nhi2183`
4. **Kaia Ecosystem Status (`entry.796130981`, required)**: `Preparing for launch (within 1-2 months)`
5. **Smart Contract Address (if deployed on Kaia) (`entry.749534464`, optional)**: *(leave blank - off-chain security tooling & MCP infrastructure)*
6. **Requested Funding Amount (in KAIA or USD) (`entry.476881532`, required)**: `$20,000 USD equivalent in KAIA (12-week 3-milestone track; $10,000 USD 5-week Phase-1 pilot option available)`
7. **Purpose of the Fund (`entry.311202582`, required)**: `Infrastructure Cost (e.g. hosting, Kaia integration)`
8. **Describe How You Will Use the Fund (`entry.1781079259`, required)**:
   > KaiaGuard-MCP v1.0.0 is an MIT open-source, zero-dependency security verification toolkit and stateless MCP server (https://kaiaguard-mcp.pages.dev) built specifically for Kaia Mainnet (Chain ID 8217), Kairos Testnet (Chain ID 1001), and LINE Mini Dapps. It enforces 34 deterministic rules across 4 Kaia-native pillars (FDEL-01..06 Fee Delegation & SenderTxHash anti-drain guard, KIPG-01..06 KIP-247/KIP-245 atomic Gas Abstraction & GSR verifier, ACCT-01..06 AccountKeyWeightedMultiSig/AccountKeyRoleBased & 0x3FD/0x3FE/0x3FF precompile + LINE Mini Dapp WebView guard, and KAIA-01..16 comment-stripped OASIS SARIF 2.1.0 static auditor) with bit-exact JS ESM and Python 3.10+ parity. Funding ($20,000 USD equiv. KAIA over 12 weeks) covers: Milestone 1 ($7,000, Weeks 1-4) - Kairos Testnet (1001) & Mainnet (8217) GitHub Action CI release, live GaslessSwapRouter registry verification packs, and hardened Fee-Payer relayer reference blueprints; Milestone 2 ($7,000, Weeks 5-8) - LINE Mini Dapp WebView & AccountKeyRoleBased integration templates, edge MCP server operations, and developer documentation; Milestone 3 ($6,000, Weeks 9-12) - Onboarding audits for early Kaia/LINE Mini Dapp builders, 10+ MIT starter templates, and community adoption deliverables. An optional $10,000 USD 5-week Phase-1 pilot is also offered.
9. **Target Outcomes or KPIs (`entry.2083376630`, required)**: `>=30 Kaia/LINE Mini Dapp repos running KaiaGuard SARIF CI, >=20 audited Fee-Delegation & KIP-247 configs, >=10 MIT Kairos-to-Mainnet starter templates, >=50 weekly stateless MCP calls, 0% gas-drain/FoT regressions in covered relayers`
10. **Link to Proposal / Notion Page / Pitch Deck (`entry.215852114`, required)**: `https://kaiaguard-mcp.pages.dev/KaiaGuard_MCP_Kaia_IOK_20k_Proposal.pdf | Repo: https://github.com/duongynhi000006-tech/kaiaguard-mcp`
11. **Wallet Address (`entry.1322511746`, required)**: `To be provided upon KYC and grant agreement execution (Kaia Mainnet Chain ID 8217 EVM-compatible address)`
12. **Other Notes (Optional) (`entry.990727095`, optional)**:
    > Working v1.0.0 prototype already live and open-source under MIT with 34 deterministic rules, 5 stateless MCP tools, bit-exact JS ESM and Python stdlib engines, and 8 synthetic calibration fixtures (tagged synthetic_calibration_fixture: true for offline CI calibration). Solo Vietnam-based APAC builder; $0 prior funding; 0% equity requested; happy to start with the $10,000 5-week Phase-1 pilot if preferred.
13. **Do you agree to share progress and outcomes with the Kaia Foundation team? (`entry.743965097`, required)**: `Yes`
14. **Kaia Foundation team member who referred or recommended this program (`entry.381620510`, optional)**: *(leave blank)*

## Milestone Budget Summary (`$20,000 USD` equiv. KAIA | `$10,000` Pilot Option)

| Milestone | Timeline | Deliverables | Budget (USD equiv. KAIA) |
| --- | --- | --- | ---: |
| M1: Core CI/SARIF & Relayer Hardening | Weeks 1-4 | Kairos `1001` / Mainnet `8217` GitHub Action, KIP-247 GSR verification packs, Fee-Payer anti-drain blueprints | `$7,000` |
| M2: LINE Mini Dapp & AccountKey Templates | Weeks 5-8 | LINE Mini Dapp WebView security templates, `AccountKeyRoleBased` key-rotation kits, edge MCP docs | `$7,000` |
| M3: Ecosystem Onboarding & GTM Adoption | Weeks 9-12 | `10+` MIT starter repos, `>= 20` audited relayer/gasless configs, `>= 30` SARIF CI repos, adoption report | `$6,000` |
| **Total Requested** | **12 Weeks** | **Full MIT Open-Source Public Good (`0%` equity)** | **`$20,000`** |
| *Optional Phase-1 Pilot* | *5 Weeks* | *M1 Core CI/SARIF + Live Kairos/Mainnet Relayer Blueprint Launch* | *`$10,000`* |
