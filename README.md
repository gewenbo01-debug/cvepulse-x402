# CVEPulse x402 · CISA KEV, FIRST EPSS, NVD CVSS & OSV Patch Triage API

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-cvepulse-x402-cbba3489/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-cvepulse-x402-cbba3489)

Zero-API-key vulnerability exploitability and SOC2 SLA triage API for AI agents and DevSecOps pipelines via **Base USDC x402** and **Streamable HTTP / stdio MCP**.

## Links

- **Live:** [cve.psyverse.fun](https://cve.psyverse.fun)
- **GitHub:** [github.com/gewenbo01-debug/cvepulse-x402](https://github.com/gewenbo01-debug/cvepulse-x402)
- **MCP Endpoint:** `https://cve.psyverse.fun/mcp`
- **All-Kit Bundle:** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)

## Endpoints

| Route | Price | Description |
|---|---|---|
| `GET/POST /api/cve/risk` | `$0.002` Base USDC | Single-CVE audit combining FIRST EPSS, CISA KEV, NVD CVSS & OSV fixed versions |
| `GET/POST /api/cve/triage` | `$0.004` Base USDC | Batch prioritize up to 25 CVEs with FIRST EPSS batch + CISA KEV + P0-P3 SLA queue |
| `GET/POST /api/cve/kev-feed` | `$0.003` Base USDC | Live CISA KEV catalog filtered by vendor, product, ransomware & days + EPSS |
| `POST /api/verify-tx` | `$19` 5-Chain USDC/USDT | Unlock self-hosted 9-file zero-dependency SecOps Triage Kit ZIP |

## Local CLI & stdio MCP

```bash
npx -y github:gewenbo01-debug/cvepulse-x402 --stdio
npx -y github:gewenbo01-debug/cvepulse-x402 --cve CVE-2024-3094
npx -y github:gewenbo01-debug/cvepulse-x402 --triage --cves CVE-2024-3094,CVE-2021-44228
npx -y github:gewenbo01-debug/cvepulse-x402 --kev --ransomware --limit 10
```

## Verify

```bash
npm test
```

Part of the [Psyverse](https://psyverse.fun) portfolio by [Gewenbo](https://psyverse.fun).
