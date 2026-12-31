# Security Policy

## Scope and Architecture

`KaiaGuard-MCP v1.0.0` is an offline, deterministic, zero-dependency verification toolkit and stateless Cloudflare Pages MCP server for the Kaia blockchain (Mainnet Chain ID `8217`, Kairos Testnet Chain ID `1001`).

- **Zero Telemetry / Zero Persistence**: Neither the CLI engines nor the Cloudflare Pages Functions store requests, API keys, private keys, wallet seeds, or user source code.
- **Zero Runtime Dependencies**: Both the Pure Web-Standard JS ESM engine (`lib/`) and Pure Python 3.10+ stdlib engine (`python/`) ship with zero external runtime packages.
- **Pre-Import Companion Integrity**: Both JS and Python CLIs verify pinned SHA-256 digests, `O_NOFOLLOW` non-symlink status, and POSIX non-world-writable permissions on all companion modules before importing or executing engine code.
- **Strict Output Path Firewall**: CLI output flags block path traversal, system paths, and secret-like file targets.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to `duongynhi000005@gmail.com` with subject `[KaiaGuard-MCP Security]`.

- **Initial Acknowledgement SLA**: Within `48` hours.
- **Triage and Remediation Plan**: Within `7` calendar days for confirmed findings.
- **Coordinated Disclosure**: Public advisory and patch release after fix verification.

Do not include live private keys, seed phrases, or production relayer secrets in vulnerability reports.
